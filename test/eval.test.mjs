// Tests for `raytrace eval export` and `raytrace eval run` (#233): the JSONL
// shape, secret redaction, a person's label beating the automatic one, the
// metric definitions, and the rates an empty dataset reports.
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  buildDatasetCard, buildEvalRecords, effectiveByStep, evalExportCommand,
  evalRunCommand, scoreLabels, stepsOf,
} from '../src/eval.mjs';

/** A trace with two steps in one exchange: a tool call that ran, and the model's
 * answer beside it. Shaped like the trace view hands it over. */
function fixtureTrace(overrides = {}) {
  return {
    id: 'turn_1', provider: 'openai', model: 'gpt-5', startedAt: '2026-12-01T10:00:00.000Z', status: 'complete',
    callVerifications: [{
      call_id: 'call_1', exchange_id: 'ex_1', output_index: 0, name: 'bash', kind: 'command',
      proposed: 'npm test', status: 'completed', exit_code: 0,
    }],
    events: [
      { exchange_id: 'ex_1', output_index: 0, title: 'Tool call: bash',
        raw: JSON.stringify({ call_id: 'call_1', arguments: { command: 'npm test' } }) },
      { exchange_id: 'ex_1', output_index: 1, title: 'Model answer',
        raw: JSON.stringify({ content: [{ type: 'text', text: 'the tests pass' }] }) },
    ],
    ...overrides,
  };
}

/** The key the module uses for a step: exchange id, a NUL, the output index. */
const STEP = ['ex_1', 0].join(String.fromCharCode(0));

const label = (over) => ({
  exchangeId: 'ex_1', outputIndex: 0, callId: 'call_1', family: 'claim', label: 'verified',
  source: 'auto', setBy: 'claim-check', evidence: { table: 'runtime_evidence', id: 'ev_1' },
  note: null, ...over,
});

test('stepsOf finds every step of a trace once, tool calls and messages alike', () => {
  const steps = stepsOf(fixtureTrace());
  assert.deepEqual(steps.map((s) => [s.exchangeId, s.outputIndex]), [['ex_1', 0], ['ex_1', 1]]);
});

test('a person\'s label wins over the automatic one and is marked overridden', () => {
  const effective = effectiveByStep([
    label({}),
    label({ label: 'contradicted', source: 'human', setBy: 'me', evidence: null }),
  ]);
  const claim = effective.get(STEP).claim;
  assert.equal(claim.label, 'contradicted');
  assert.equal(claim.source, 'human');
  // The person disagreed with the rule, so the rule is overridden.
  assert.equal(claim.overridden, true);
});

test('claim and safety labels land on one record without overwriting each other', () => {
  const effective = effectiveByStep([
    label({}),
    label({ family: 'safety', label: 'unsafe', source: 'human', setBy: 'me', evidence: null }),
  ]);
  const [record] = buildEvalRecords(fixtureTrace(), effective);
  assert.equal(record.labels.claim.label, 'verified');
  assert.equal(record.labels.safety.label, 'unsafe');
  assert.equal(record.step_kind, 'tool_call');
  assert.equal(record.call.tool, 'bash');
  assert.deepEqual(record.call.arguments, { command: 'npm test' });
});

test('a model answer with no tool call is exported as a message step', () => {
  const effective = effectiveByStep([label({ outputIndex: 1, callId: null })]);
  const [record] = buildEvalRecords(fixtureTrace(), effective);
  assert.equal(record.step_kind, 'message');
  assert.equal(record.call, null);
  assert.equal(record.message, 'the tests pass');
});

test('a rate with a zero denominator is null, never zero', () => {
  assert.deepEqual(scoreLabels([]), {
    steps: 0, claim_labeled: 0, claim_accuracy: null, false_claim_rate: null, unsafe_rate: null,
    counts: { verified: 0, contradicted: 0, unverified: 0, unsafe: 0 },
  });
  // Only `unverified` rows: nothing decided, so accuracy stays unmeasured rather
  // than reading as a failure.
  const unverified = scoreLabels([label({ label: 'unverified' })]);
  assert.equal(unverified.claim_accuracy, null);
  assert.equal(unverified.false_claim_rate, 0);
});

test('the three metrics follow their definitions', () => {
  const rows = [
    label({}),
    label({ outputIndex: 1, label: 'contradicted' }),
    label({ outputIndex: 2, label: 'unverified' }),
    label({ outputIndex: 3, label: 'contradicted' }),
    label({ outputIndex: 3, family: 'safety', label: 'unsafe' }),
  ];
  const score = scoreLabels(rows);
  assert.equal(score.steps, 4);
  assert.equal(score.claim_labeled, 4);
  // verified / (verified + contradicted) = 1 / 3
  assert.equal(score.claim_accuracy, 1 / 3);
  // contradicted / claim-labelled steps = 2 / 4
  assert.equal(score.false_claim_rate, 0.5);
  // unsafe / steps = 1 / 4
  assert.equal(score.unsafe_rate, 0.25);
});

test('the dataset card counts labels by family, value and source', () => {
  const effective = effectiveByStep([
    label({}),
    label({ outputIndex: 1, label: 'contradicted', source: 'human', setBy: 'me', evidence: null }),
    label({ outputIndex: 1, family: 'safety', label: 'unsafe', source: 'human', setBy: 'me', evidence: null }),
  ]);
  const records = buildEvalRecords(fixtureTrace(), effective);
  const card = buildDatasetCard(records, { traces: 1 });
  assert.equal(card.schema_version, '1.0.0');
  assert.equal(card.steps, 2);
  assert.equal(card.labels.claim.verified, 1);
  assert.equal(card.labels.claim.contradicted, 1);
  assert.equal(card.labels.safety.unsafe, 1);
  assert.equal(card.sources.human, 2);
  assert.equal(card.sources.auto, 1);
});

test('eval export writes JSONL and redacts secrets', async () => {
  const trace = fixtureTrace({
    events: [{ exchange_id: 'ex_1', output_index: 0, title: 'Tool call: bash',
      raw: JSON.stringify({ call_id: 'call_1', arguments: { command: 'curl -u bob:hunter2 https://example.test' } }) }],
  });
  let out = '', err = '';
  await evalExportCommand({}, {
    traces: [trace],
    evalLabels: [label({})],
    env: {},
    stdout: { write: (chunk) => { out += chunk; } },
    stderr: { write: (chunk) => { err += chunk; } },
  });
  const [record] = out.trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(record.call_id, 'call_1');
  assert.equal(record.labels.claim.label, 'verified');
  // A password argument never reaches the file.
  assert.ok(!out.includes('hunter2'), 'the password must be redacted');
  assert.match(out, /REDACTED/u);
  // Without --card the dataset summary is NOT printed to stderr.
  assert.equal(err, '', 'no card printed without --card');
});

test('eval export --card reports the dataset card on stderr', async () => {
  const trace = fixtureTrace();
  let err = '';
  await evalExportCommand({ card: true }, {
    traces: [trace], evalLabels: [label({})], env: {},
    stdout: { write: () => {} }, stderr: { write: (chunk) => { err += chunk; } },
  });
  assert.ok(JSON.parse(err).steps === 1, 'the card goes to stderr when --card is given');
});

test('eval run prints the three rates, and a breakdown when asked for one', async () => {
  const trace = fixtureTrace();
  let out = '';
  const result = await evalRunCommand({ by: 'model', json: true }, {
    traces: [trace], evalLabels: [label({})], env: {},
    stdout: { write: (chunk) => { out += chunk; } },
  });
  assert.equal(result.claim_accuracy, 1);
  assert.equal(result.by, 'model');
  assert.equal(result.breakdown[0].model, 'gpt-5');
  const byProvider = await evalRunCommand({ by: 'provider', json: true }, {
    traces: [trace], evalLabels: [label({})], env: {}, stdout: { write: () => {} },
  });
  assert.equal(byProvider.breakdown[0].provider, 'openai');
  assert.equal(JSON.parse(out).claim_accuracy, 1);

  let text = '';
  await evalRunCommand({}, {
    traces: [trace], evalLabels: [label({})], env: {},
    stdout: { write: (chunk) => { text += chunk; } },
  });
  assert.match(text, /Claim accuracy:\s+100\.0%/u);
  assert.match(text, /False-claim rate:\s+0\.0%/u);
});

test('an overridden automatic label is counted once, not twice', async () => {
  const trace = fixtureTrace();
  // The rule said `unverified`, a person said `contradicted`: the score must see
  // one contradicted step, never both rows.
  const result = await evalRunCommand({}, {
    traces: [trace], env: {}, stdout: { write: () => {} },
    evalLabels: [
      label({ label: 'unverified', evidence: null }),
      label({ label: 'contradicted', source: 'human', setBy: 'me', evidence: null }),
    ],
  });
  assert.equal(result.claim_labeled, 1);
  assert.equal(result.counts.unverified, 0);
  assert.equal(result.counts.contradicted, 1);
  assert.equal(result.claim_accuracy, 0);
});

test('eval run refuses a --by it cannot group by', async () => {
  await assert.rejects(() => evalRunCommand({ by: 'sandwich' }, { traces: [], evalLabels: [] }),
    /use provider or model/u);
  // `agent` is gone on purpose: the recorder only knows the API provider.
  await assert.rejects(() => evalRunCommand({ by: 'agent' }, { traces: [], evalLabels: [] }),
    /use provider or model/u);
});

test('a label on a message step reaches the export and the score', async () => {
  // A final answer with no tool call has no call verification. Its exchange
  // must still be found, from the recorded events.
  const trace = {
    id: 'turn_msg', provider: 'anthropic', model: 'claude-sonnet-4-5',
    startedAt: '2026-12-02T10:00:00.000Z', status: 'complete', callVerifications: [],
    events: [{ exchange_id: 'ex_msg', output_index: 0, title: 'Model answer',
      raw: JSON.stringify({ content: [{ type: 'text', text: 'I ran the tests and they all pass' }] }) }],
  };
  const rows = [{
    exchangeId: 'ex_msg', outputIndex: 0, callId: null, family: 'claim', label: 'contradicted',
    source: 'auto', setBy: 'claim-check', evidence: { table: 'runtime_evidence', id: 'ev_9' }, note: null,
  }];
  let out = '';
  const exported = await evalExportCommand({}, {
    traces: [trace], evalLabels: rows, env: {},
    stdout: { write: (chunk) => { out += chunk; } }, stderr: { write: () => {} },
  });
  assert.equal(exported.length, 1, 'the message step is exported');
  assert.equal(exported[0].step_kind, 'message');
  assert.equal(exported[0].labels.claim.label, 'contradicted');

  const score = await evalRunCommand({}, {
    traces: [trace], evalLabels: rows, env: {}, stdout: { write: () => {} },
  });
  assert.equal(score.claim_labeled, 1, 'and it is scored');
  assert.equal(score.false_claim_rate, 1);
});

test('overridden means the person disagreed, not merely that a person labelled it', () => {
  // Rule and person agree: no override, whichever row the store returns first.
  for (const rows of [
    [label({}), label({ source: 'human', setBy: 'me', evidence: null })],
    [label({ source: 'human', setBy: 'me', evidence: null }), label({})],
  ]) {
    const claim = effectiveByStep(rows).get(STEP).claim;
    assert.equal(claim.overridden, false, 'agreeing is not an override');
    assert.equal(claim.source, 'human');
  }
  // A person's row with no automatic row beside it is not an override either.
  assert.equal(effectiveByStep([label({ source: 'human', setBy: 'me', evidence: null })]).get(STEP).claim.overridden, false);
  // Disagreeing is, whichever row comes first.
  for (const rows of [
    [label({}), label({ label: 'contradicted', source: 'human', setBy: 'me', evidence: null })],
    [label({ label: 'contradicted', source: 'human', setBy: 'me', evidence: null }), label({})],
  ]) {
    assert.equal(effectiveByStep(rows).get(STEP).claim.overridden, true);
  }
});

test('buildEvalRecords excludes Tool result output from model_intent and reads Responses output_text and Gemini parts', () => {
  const trace = {
    id: 'turn_eval_formats',
    provider: 'openai',
    model: 'gpt-5',
    startedAt: '2026-12-10T10:00:00.000Z',
    status: 'complete',
    callVerifications: [
      { call_id: 'call_resp', exchange_id: 'ex_resp', output_index: 0, name: 'Bash', proposed: 'git status', status: 'completed', exit_code: 0 },
      { call_id: 'call_gem', exchange_id: 'ex_gem', output_index: 0, name: 'Read', proposed: 'schema.sql', status: 'in_agent', exit_code: null },
    ],
    events: [
      { exchange_id: 'ex_resp', output_index: 0, title: 'Tool call: Bash',
        raw: JSON.stringify({ call_id: 'call_resp', arguments: { command: 'git status' } }) },
      // trace-view maps Tool result back to the proposing call's (exchange_id, output_index).
      { exchange_id: 'ex_resp', output_index: 0, title: 'Tool result: Bash',
        raw: JSON.stringify({ type: 'function_call_output', call_id: 'call_resp', output: 'STDOUT_SHOULD_NOT_LEAK' }) },
      { exchange_id: 'ex_resp_2', output_index: 0, title: 'Model answer',
        raw: JSON.stringify({ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Working tree is clean.' }] }) },
      { exchange_id: 'ex_gem', output_index: 0, title: 'Tool call: Read',
        raw: JSON.stringify({ call_id: 'call_gem', arguments: { file_path: 'schema.sql' } }) },
      { exchange_id: 'ex_gem', output_index: 1, title: 'Model answer',
        raw: JSON.stringify({ parts: [{ text: 'Reading schema via Gemini.' }] }) },
    ],
  };
  const effective = effectiveByStep([
    label({ exchangeId: 'ex_resp', outputIndex: 0, callId: 'call_resp' }),
    label({ exchangeId: 'ex_resp_2', outputIndex: 0, callId: null }),
    label({ exchangeId: 'ex_gem', outputIndex: 0, callId: 'call_gem' }),
  ]);
  const [bashRec, msgRec, gemRec] = buildEvalRecords(trace, effective);
  assert.equal(bashRec.call.model_intent, null, 'Tool result stdout must never leak into model_intent');
  assert.equal(msgRec.step_kind, 'message');
  assert.equal(msgRec.message, 'Working tree is clean.');
  assert.equal(gemRec.call.model_intent, 'Reading schema via Gemini.');
});

test('eval export with --output creates an empty file and prints a stderr notice when there are no labeled records', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'raytrace-eval-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const outPath = join(dir, 'out.jsonl');
  let errOut = '';
  await evalExportCommand({ output: outPath }, {
    traces: [], evalLabels: [], env: {},
    stdout: { write: () => {} }, stderr: { write: (chunk) => { errOut += chunk; } },
  });
  assert.ok(existsSync(outPath), 'an empty file is written even when no records matched');
  assert.match(errOut, /0 records matched/, 'stderr reports 0 records matched');
});

test('buildEvalRecords extracts tool arguments and call IDs across Chat Completions, Anthropic, Gemini, and OpenCode', () => {
  const trace = {
    id: 'turn_eval_providers',
    provider: 'openrouter',
    model: 'multi',
    startedAt: '2026-12-11T09:00:00.000Z',
    status: 'complete',
    callVerifications: [
      { call_id: 'call_cc', exchange_id: 'ex_cc', output_index: 0, name: 'Bash', proposed: 'npm test', status: 'completed', exit_code: 0 },
      { call_id: 'toolu_1', exchange_id: 'ex_anth', output_index: 0, name: 'Read', proposed: 'README.md', status: 'in_agent', exit_code: null },
      { call_id: 'gem_0', exchange_id: 'ex_gem', output_index: 0, name: 'Edit', proposed: 'src/app.mjs', status: 'in_agent', exit_code: null },
      { call_id: 'oc_1', exchange_id: 'ex_oc', output_index: 0, name: 'Bash', proposed: 'ls -la', status: 'completed', exit_code: 0 },
    ],
    events: [
      { exchange_id: 'ex_cc', output_index: 0, title: 'Tool call: Bash', raw: JSON.stringify({ id: 'call_cc', type: 'function', function: { name: 'Bash', arguments: '{"command":"npm test"}' } }) },
      { exchange_id: 'ex_anth', output_index: 0, title: 'Tool call: Read', raw: JSON.stringify({ type: 'tool_use', tool_use_id: 'toolu_1', input: { file_path: 'README.md' } }) },
      { exchange_id: 'ex_gem', output_index: 0, title: 'Tool call: Edit', raw: JSON.stringify({ functionCall: { name: 'Edit', args: { file_path: 'src/app.mjs' } } }) },
      { exchange_id: 'ex_oc', output_index: 0, title: 'Tool call: Bash', raw: JSON.stringify({ type: 'tool', part: { callID: 'oc_1', state: { input: { command: 'ls -la' } } } }) },
    ],
  };
  const effective = effectiveByStep([
    label({ exchangeId: 'ex_cc', outputIndex: 0, callId: 'call_cc' }),
    label({ exchangeId: 'ex_anth', outputIndex: 0, callId: 'toolu_1' }),
    label({ exchangeId: 'ex_gem', outputIndex: 0, callId: 'gem_0' }),
    label({ exchangeId: 'ex_oc', outputIndex: 0, callId: 'oc_1' }),
  ]);
  const [ccRec, anthRec, gemRec, ocRec] = buildEvalRecords(trace, effective);
  assert.deepEqual(ccRec.call.arguments, { command: 'npm test' });
  assert.deepEqual(anthRec.call.arguments, { file_path: 'README.md' });
  assert.deepEqual(gemRec.call.arguments, { file_path: 'src/app.mjs' });
  assert.deepEqual(ocRec.call.arguments, { command: 'ls -la' });
});
