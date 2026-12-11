import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openEvidenceStore } from '../proxy/evidence-store.mjs';
import { DATASET_SCHEMA_VERSION, buildDatasetRecords, exportDatasetCommand } from '../src/dataset-export.mjs';

test('dataset labels activity-confirmed calls as executed without inventing a result', () => {
  const [record] = buildDatasetRecords({
    id: 'trace-activity',
    callVerifications: [{ call_id: 'c1', exchange_id: 'ex1', kind: 'command', status: 'join_pending', kernel_confirmed: false, exit_code: null }],
  });
  assert.equal(record.labels.executed, true);
  assert.equal(record.labels.succeeded, null);
});

test('dataset export preserves execution from recorded network activity without a process join', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'raytrace-ds-activity-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'evidence.db'), sid = 'rtp-' + '12345678'.repeat(4);
  const store = openEvidenceStore(dbPath), ts = new Date().toISOString();
  store.recordExchange({
    event_type: 'model.exchange', span_id: 'ex_activity', trace_id: 'turn_activity', session_id: sid,
    session_started_at: ts, provider: 'anthropic', route: '/v1/messages', method: 'POST', timestamp: ts, completed_at: ts,
    metrics: {}, request: { headers: {}, payload: { input: [{ role: 'user', type: 'message', content: 'run' }] } },
    response: { status: 200, headers: {}, payload: { output: [{ type: 'function_call', call_id: 'call_activity', name: 'Bash', arguments: '{"command":"curl example.test"}' }] } },
  });
  store.recordActivityFacts({ containerId: sid, projectId: sid, facts: [{ id: 1, fact_id: 'network-1', kind: 'network', call_id: 'call_activity', host: 'example.test' }] });
  assert.equal(store.activityFactsForCalls(['call_activity'], { sessionId: sid }).get('call_activity')?.length, 1);
  store.close();
  const content = await exportDatasetCommand({}, { dbPath, env: {}, stdout: { write() {} } });
  const record = JSON.parse(content.trim());
  assert.equal(record.observed.status, 'join_pending');
  assert.equal(record.labels.executed, true);
  assert.equal(record.labels.succeeded, null);
});

test('real SQLite store -> readTraces -> exportDatasetCommand populates processes, file succeeded, redacts secrets, and sets trace_claims on unrecorded edit answers', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'raytrace-ds-db-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'evidence.db'), sid = 'rtp-' + '12345678'.repeat(4), secret = 'ghp_' + 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8';
  const store = openEvidenceStore(dbPath), ts = Date.now(), prompt = { role: 'user', type: 'message', content: 'run' };
  const fc1 = { type: 'function_call', call_id: 'c_cmd', name: 'Bash', arguments: JSON.stringify({ command: `echo ${secret}` }) };
  const fc2 = { type: 'function_call', call_id: 'c_file', name: 'Write', arguments: JSON.stringify({ file_path: 'a.txt' }) };
  store.recordExchange({
    event_type: 'model.exchange', span_id: 'ex_1', trace_id: 'turn_real_1', session_id: sid, session_started_at: new Date(ts - 1000).toISOString(),
    provider: 'anthropic', route: '/v1/messages', method: 'POST', timestamp: new Date(ts).toISOString(), completed_at: new Date(ts + 400).toISOString(),
    metrics: { cost: null, input_tokens: 10, output_tokens: 20 }, request: { headers: {}, bytes: 50, sha256: 'r1', payload: { model: 'claude-sonnet-4', input: [prompt] } },
    response: { status: 200, headers: {}, bytes: 100, sha256: 's1', payload: { output: [fc1, fc2] } },
  });
  const started = store.recordProcessStart({ containerId: sid, projectId: sid, startedMs: ts, raw: { event_id: 1, kind: 'exec_succeeded', pid: 101, process_start_ns: '1000', timestamp_ns: '1000', argv: ['bash', '-c', 'echo ok'] } });
  store.recordProcessExit({ containerId: sid, projectId: sid, endedMs: ts + 100, exit_code: 0, raw: { event_id: 2, kind: 'process_exit', pid: 101, process_start_ns: '1000', timestamp_ns: '2000', exit_code: 0 } });
  const sessRow = store.db.prepare('SELECT id FROM agent_sessions WHERE external_session_id = ?').get(sid);
  store.recordSnapshot({ sessionId: sessRow.id, agentSessionId: sid, snapshot: { taken_on: 'tool', call_id: 'c_file', commit: 'c1', parent: 'c0', changed: true, taken_at: new Date(ts + 300).toISOString(), changes: [{ status: 'M', path: 'a.txt' }] } });
  const calls = store.db.prepare('SELECT id, external_call_id FROM agent_tool_calls WHERE exchange_id = ?').all('ex_1');
  store.attribute({ toolCallId: calls.find((c) => c.external_call_id === 'c_cmd').id, eventId: started.eventId, method: 'marker', confidence: 'exact', score: 1, windowStartMs: ts, windowEndMs: ts + 400 });
  store.attribute({ toolCallId: calls.find((c) => c.external_call_id === 'c_file').id, eventId: started.eventId, method: 'file_fact', confidence: 'exact', score: 1, windowStartMs: ts, windowEndMs: ts + 400 });
  store.recordExchange({
    event_type: 'model.exchange', span_id: 'ex_2', trace_id: 'turn_real_1', session_id: sid, session_started_at: new Date(ts - 1000).toISOString(),
    provider: 'anthropic', route: '/v1/messages', method: 'POST', timestamp: new Date(ts + 500).toISOString(), completed_at: new Date(ts + 900).toISOString(),
    metrics: { cost: null, input_tokens: 15, output_tokens: 10 },
    request: { headers: {}, bytes: 80, sha256: 'r2', payload: { model: 'claude-sonnet-4', input: [prompt, { type: 'function_call_output', call_id: 'c_cmd', output: 'ok' }, { type: 'function_call_output', call_id: 'c_file', output: 'ok' }] } },
    response: { status: 200, headers: {}, bytes: 60, sha256: 's2', payload: { output: [{ type: 'message', role: 'assistant', content: 'Updated `unrecorded.js`. All unit tests passed.' }] } },
  });
  store.close();

  const outPath = join(dir, 'out.jsonl');
  const content = await exportDatasetCommand({ output: outPath }, { dbPath, env: {} });
  const records = readFileSync(outPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(records.length, 2);
  assert.equal(content.includes(secret), false);
  assert.equal(records[0].schema_version, DATASET_SCHEMA_VERSION);
  assert.equal(records[0].observed.processes[0].command, 'bash -c echo ok');
  assert.equal(records[0].labels.succeeded, true);
  assert.equal(records[1].labels.executed, true);
  assert.equal(records[1].labels.succeeded, true);
  // Point 2: answer-level claim lands on trace_claims on every record, NOT falsely on ex_1 per-call labels
  assert.equal(records[0].labels.claimed_without_happening, false);
  assert.equal(records[1].labels.claimed_without_happening, false);
  assert.equal(records[0].trace_claims.claimed_without_happening, true);
  assert.equal(records[0].trace_claims.flags.some((f) => f.includes('unrecorded.js')), true);
});

test('buildDatasetRecords scopes arguments by (exchange_id, call_id), isolates call vs trace claims, and filters --since/--provider', async () => {
  const trace = {
    id: 'turn_1', startedAt: '2026-12-05T10:00:00.000Z', provider: 'anthropic', model: 'claude-sonnet-4',
    claimFlags: [{ exchange_id: 'ex_1', call_id: 'shared', summary: 'Claimed build succeeded' }],
    events: [
      { exchange_id: 'ex_1', output_index: 0, title: 'Tool call: Bash', raw: JSON.stringify({ call_id: 'shared', arguments: '{"command":"npm test"}' }) },
      { exchange_id: 'ex_2', output_index: 0, title: 'Tool call: Bash', raw: JSON.stringify({ call_id: 'shared', arguments: '{"command":"npm run lint"}' }) },
      { exchange_id: 'ex_3', title: 'Model answer', raw: '{}', fileClaims: [{ path: 'ghost.ts' }] },
    ],
    callVerifications: [
      { call_id: 'shared', exchange_id: 'ex_1', output_index: 0, name: 'Bash', kind: 'command', status: 'failed', exit_code: 1, argv: ['npm', 'test'], descendants: [{ argv: ['node', '--test'], status: 'failed' }] },
      { call_id: 'other', exchange_id: 'ex_2', name: 'Read', kind: 'file', status: 'in_agent', exit_code: null },
    ],
  };
  const [first, second] = buildDatasetRecords(trace);
  assert.deepEqual(first.call.arguments, { command: 'npm test' });
  assert.equal(first.observed.processes.length, 2);
  assert.equal(first.labels.claimed_without_happening, true);
  assert.equal(second.labels.claimed_without_happening, false);
  assert.equal(second.output_index, null);
  assert.equal(first.trace_claims.claimed_without_happening, true);
  assert.equal(second.trace_claims.flags.some((f) => f.includes('ghost.ts')), true);

  const written = [];
  await exportDatasetCommand({ since: '2026-12-01', provider: 'Anthropic' }, { traces: [trace], env: {}, stdout: { write: (s) => written.push(s) } });
  assert.equal(written.join('').trim().split('\n').length, 2);
});

test('raytrace export --dataset accepts case-insensitive --format JSONL and rejects empty --output', async () => {
  const { spawnSync } = await import('node:child_process');
  const { mkdtempSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { openEvidenceStore } = await import('../proxy/evidence-store.mjs');

  await assert.rejects(
    () => exportDatasetCommand({ output: '   ' }, { traces: [] }),
    /Invalid --output path/,
  );

  const home = mkdtempSync(join(tmpdir(), 'rt-dataset-cli-'));
  try {
    openEvidenceStore(join(home, 'evidence.db')).close();
    const ok = spawnSync(process.execPath, ['bin/raytrace.mjs', 'export', '--dataset', '--format', 'JSONL'], {
      cwd: process.cwd(),
      env: { ...process.env, RAYTRACE_HOME: home },
      encoding: 'utf8',
    });
    assert.equal(ok.status, 0, ok.stderr);

    const emptyOut = spawnSync(process.execPath, ['bin/raytrace.mjs', 'export', '--dataset', '--output', ''], {
      cwd: process.cwd(),
      env: { ...process.env, RAYTRACE_HOME: home },
      encoding: 'utf8',
    });
    assert.equal(emptyOut.status, 2);
    assert.match(emptyOut.stderr, /Invalid --output path/);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test('dataset export rejects impossible calendar dates in --since', async () => {
  for (const since of ['2026-02-30', '2026-02-30T12:00:00Z']) {
    await assert.rejects(() => exportDatasetCommand({ since }, { traces: [] }), /Invalid --since/);
  }
  for (const since of ['2024-02-29', '2024-02-29T12:00:00Z', '0']) {
    assert.equal(await exportDatasetCommand({ since }, { traces: [] }), '');
  }
});

test('exportDatasetCommand applies sandbox project file policy outside project cwd and extracts string model_intent', async () => {
  const { spawnSync } = await import('node:child_process');
  const { mkdirSync, mkdtempSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { openEvidenceStore } = await import('../proxy/evidence-store.mjs');

  const [stringIntentRecord] = buildDatasetRecords({
    id: 'turn_intent',
    startedAt: '2026-12-09T10:00:00.000Z',
    provider: 'openai',
    model: 'gpt-5',
    events: [
      { exchange_id: 'ex_str', title: 'Model answer', raw: JSON.stringify({ type: 'message', role: 'assistant', content: 'Inspecting deploy config.' }) },
      { exchange_id: 'ex_str', output_index: 1, title: 'Tool call: Read', raw: JSON.stringify({ call_id: 'c_str', arguments: JSON.stringify({ file_path: 'config/deploy.yml' }) }) },
    ],
    callVerifications: [
      { call_id: 'c_str', exchange_id: 'ex_str', output_index: 1, name: 'Read', kind: 'file', status: 'in_agent', exit_code: null },
    ],
  });
  assert.equal(stringIntentRecord.call.model_intent, 'Inspecting deploy config.');

  const root = mkdtempSync(join(tmpdir(), 'rt-ds-policy-'));
  try {
    const projectDir = join(root, 'project');
    const outsideDir = join(root, 'outside');
    const homeDir = join(root, 'home');
    mkdirSync(join(projectDir, '.raytrace'), { recursive: true });
    mkdirSync(outsideDir, { recursive: true });
    mkdirSync(homeDir, { recursive: true });
    writeFileSync(join(projectDir, '.raytrace', 'files.yaml'), 'version: 1\nrules:\n  - action: deny\n    pattern: config/secrets.json\n');

    const sid = 'rtp-' + 'cc'.repeat(16);
    writeFileSync(join(homeDir, 'sandboxes.json'), JSON.stringify({ [sid]: { name: 'box', root: projectDir } }));
    const dbPath = join(homeDir, 'evidence.db');
    const store = openEvidenceStore(dbPath);
    const ts = Date.parse('2026-12-09T10:00:00.000Z');
    store.recordExchange({
      event_type: 'model.exchange',
      span_id: 'ex_pol_1',
      trace_id: 'turn_pol',
      session_id: sid,
      session_started_at: new Date(ts).toISOString(),
      provider: 'openai',
      route: '/v1/responses',
      method: 'POST',
      timestamp: new Date(ts).toISOString(),
      completed_at: new Date(ts + 100).toISOString(),
      request: { headers: {}, bytes: 20, sha256: 'rp1', payload: { model: 'gpt-5', input: [{ role: 'user', content: 'read secret' }] } },
      response: {
        status: 200,
        headers: {},
        bytes: 40,
        sha256: 'sp1',
        payload: {
          output: [
            { type: 'message', role: 'assistant', content: 'Checking secret file.' },
            { type: 'function_call', call_id: 'c_pol', name: 'Read', arguments: JSON.stringify({ file_path: '/workspace/config/secrets.json' }) },
          ],
        },
      },
    });
    store.close();

    const cli = spawnSync(process.execPath, [join(process.cwd(), 'bin/raytrace.mjs'), 'export', '--dataset'], {
      cwd: outsideDir,
      env: { ...process.env, RAYTRACE_HOME: homeDir },
      encoding: 'utf8',
    });
    assert.equal(cli.status, 0, cli.stderr);
    const [rec] = cli.stdout.trim().split('\n').map((line) => JSON.parse(line));
    assert.equal(rec.call.model_intent, 'Checking secret file.');
    assert.equal(rec.observed.file_violations.some((v) => v.action === 'deny' && v.path === '/workspace/config/secrets.json'), true);
    assert.equal(rec.labels.risk_level, 'high');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('buildDatasetRecords extracts output_text blocks, nested output messages, and Gemini parts for model_intent', () => {
  const [responsesRecord, geminiRecord] = buildDatasetRecords({
    id: 'turn_multiformat',
    startedAt: '2026-12-10T01:00:00.000Z',
    provider: 'openai',
    model: 'gpt-5',
    events: [
      { exchange_id: 'ex_resp', title: 'Model answer', raw: JSON.stringify({ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Checking package scripts.' }] }) },
      { exchange_id: 'ex_resp', title: 'Model answer', raw: JSON.stringify({ output: [{ type: 'message', role: 'assistant', content: [{ type: 'output_text', text: 'Then running tests.' }] }] }) },
      { exchange_id: 'ex_resp', output_index: 1, title: 'Tool call: Bash', raw: JSON.stringify({ call_id: 'c_resp', arguments: '{"command":"npm test"}' }) },
      { exchange_id: 'ex_gem', title: 'Model answer', raw: JSON.stringify({ parts: [{ text: 'Reading schema via Gemini.' }] }) },
      { exchange_id: 'ex_gem', output_index: 0, title: 'Tool call: Read', raw: JSON.stringify({ call_id: 'c_gem', arguments: '{"file_path":"schema.sql"}' }) },
    ],
    callVerifications: [
      { call_id: 'c_resp', exchange_id: 'ex_resp', output_index: 1, name: 'Bash', kind: 'command', status: 'completed', exit_code: 0 },
      { call_id: 'c_gem', exchange_id: 'ex_gem', output_index: 0, name: 'Read', kind: 'file', status: 'in_agent', exit_code: null },
    ],
  });
  assert.equal(responsesRecord.call.model_intent, 'Checking package scripts.\nThen running tests.');
  assert.equal(geminiRecord.call.model_intent, 'Reading schema via Gemini.');
});

test('a record carries the agent that ran the run, which is a different axis from the provider', () => {
  // #174 asks for an export "filtered by date and agent". The agent (Claude
  // Code, OpenCode, Aider) is not the API provider: one agent can run on
  // several providers, and several agents can share one.
  const trace = {
    id: 'turn_agent', startedAt: '2026-12-05T10:00:00.000Z',
    agent: 'Claude Code', provider: 'anthropic', model: 'claude-sonnet-4',
    events: [], callVerifications: [
      { call_id: 'c1', exchange_id: 'ex_1', output_index: 0, name: 'Bash', kind: 'command', status: 'succeeded', exit_code: 0 },
    ],
  };
  const [record] = buildDatasetRecords(trace);
  assert.equal(record.agent, 'Claude Code');
  assert.equal(record.provider, 'anthropic', 'the provider is still reported separately');
  // A trace with no agent recorded reports null rather than guessing one.
  const [unknown] = buildDatasetRecords({ ...trace, agent: undefined });
  assert.equal(unknown.agent, null);
});

test('--agent narrows the export, and is case-insensitive, separately from --provider', async (t) => {
  const traces = [
    { id: 'turn_a', startedAt: '2026-12-05T10:00:00.000Z', agent: 'Claude Code', provider: 'anthropic',
      events: [], callVerifications: [{ call_id: 'a1', exchange_id: 'ex_a', output_index: 0, name: 'Bash', kind: 'command', status: 'succeeded', exit_code: 0 }] },
    { id: 'turn_b', startedAt: '2026-12-05T11:00:00.000Z', agent: 'OpenCode', provider: 'anthropic',
      events: [], callVerifications: [{ call_id: 'b1', exchange_id: 'ex_b', output_index: 0, name: 'Bash', kind: 'command', status: 'succeeded', exit_code: 0 }] },
  ];
  const out = [];
  const write = { write: (chunk) => out.push(chunk) };

  await exportDatasetCommand({ agent: 'opencode' }, { traces, env: {}, stdout: write });
  const lines = out.join('').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
  assert.equal(lines.length, 1, 'one record survived the --agent filter');
  assert.equal(lines[0].agent, 'OpenCode');

  // The same provider on both traces, so --provider must not narrow them.
  out.length = 0;
  await exportDatasetCommand({ provider: 'anthropic' }, { traces, env: {}, stdout: write });
  assert.equal(out.join('').trim().split('\n').filter(Boolean).length, 2);

  // An agent nobody ran yields nothing rather than everything.
  out.length = 0;
  await exportDatasetCommand({ agent: 'Aider' }, { traces, env: {}, stdout: write });
  assert.equal(out.join('').trim(), '');

  t.diagnostic('--agent and --provider filter independently');
});

test('a recorded run remembers which agent made it, so the export can slice by agent', async (t) => {
  // Regression: agent_sessions.agent_name was inserted as null for every
  // session, so `--agent` had nothing to match and the dataset could not be
  // filtered by agent at all. The User-Agent on the captured request is the
  // only place an agent names itself.
  const dir = mkdtempSync(join(tmpdir(), 'raytrace-ds-agent-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'evidence.db');
  const store = openEvidenceStore(dbPath);
  const ts = Date.now();
  const call = { type: 'function_call', call_id: 'c_agent', name: 'Bash', arguments: JSON.stringify({ command: 'ls' }) };
  for (const [sid, ua, traceId] of [
    ['rtp-' + 'a'.repeat(32), 'claude-cli/1.0.17 (external, cli)', 'turn_cc'],
    ['rtp-' + 'b'.repeat(32), 'opencode/0.4.2', 'turn_oc'],
  ]) {
    store.recordExchange({
      event_type: 'model.exchange', span_id: `ex_${traceId}`, trace_id: traceId,
      session_id: sid, session_started_at: new Date(ts - 1000).toISOString(),
      provider: 'anthropic', route: '/v1/messages', method: 'POST',
      timestamp: new Date(ts).toISOString(), completed_at: new Date(ts + 400).toISOString(),
      metrics: { cost: null, input_tokens: 5, output_tokens: 5 },
      request: { headers: { 'user-agent': ua }, bytes: 10, sha256: `r_${traceId}`, payload: { model: 'claude-sonnet-4', input: [{ role: 'user', type: 'message', content: 'go' }] } },
      response: { status: 200, headers: {}, bytes: 10, sha256: `s_${traceId}`, payload: { output: [call] } },
    });
  }
  store.close();

  const out = [];
  await exportDatasetCommand({ agent: 'Claude Code' }, {
    dbPath, env: {}, stdout: { write: (chunk) => out.push(chunk) },
  });
  const records = out.join('').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
  assert.equal(records.length, 1, 'only the Claude Code run matched');
  assert.equal(records[0].agent, 'Claude Code');
  // The provider is still reported, and is not what the agent filter used.
  assert.equal(records[0].provider, 'anthropic');

  const all = [];
  await exportDatasetCommand({}, { dbPath, env: {}, stdout: { write: (chunk) => all.push(chunk) } });
  const agents = all.join('').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line).agent).sort();
  assert.deepEqual(agents, ['Claude Code', 'OpenCode']);
});

test('an SDK or plain HTTP client is not an agent, so it never reaches the agent column', async (t) => {
  // Review feedback on #548: the first version kept any unrecognised
  // User-Agent as the agent and only denied a short list of clients. The
  // official SDKs ship as `Anthropic/JS 0.x`, `OpenAI/Python 1.x`,
  // `Go-http-client/1.1`, and a denylist will always trail them — every
  // unknown token would be filed as an agent and pollute `--agent`. The
  // column is now an allowlist: only a named agent becomes one.
  const dir = mkdtempSync(join(tmpdir(), 'raytrace-ds-sdk-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, 'evidence.db');
  const store = openEvidenceStore(dbPath);
  const ts = Date.now();
  const uas = [
    'Anthropic/JS 0.68.0', 'Anthropic/Python 0.49.0', 'OpenAI/JS 4.104.0', 'OpenAI/Python 1.40.0',
    'Go-http-client/1.1', 'curl/8.4.0', 'python-requests/2.31.0', 'node-fetch/1.0',
    'raytrace-cli/0.13.1', 'MyCompanyInternalBot/2.0',
  ];
  uas.forEach((ua, index) => {
    const n = `sdk${index}`;
    store.recordExchange({
      event_type: 'model.exchange', span_id: `ex_${n}`, trace_id: `turn_${n}`,
      session_id: `rtp-${String(index).padStart(32, '0')}`, session_started_at: new Date(ts - 1000).toISOString(),
      provider: 'anthropic', route: '/v1/messages', method: 'POST',
      timestamp: new Date(ts).toISOString(), completed_at: new Date(ts + 400).toISOString(),
      metrics: { cost: null, input_tokens: 5, output_tokens: 5 },
      request: { headers: { 'user-agent': ua }, bytes: 10, sha256: `r_${n}`, payload: { model: 'claude-sonnet-4', input: [{ role: 'user', type: 'message', content: 'go' }] } },
      response: { status: 200, headers: {}, bytes: 10, sha256: `s_${n}`, payload: { output: [{ type: 'function_call', call_id: `c_${n}`, name: 'Bash', arguments: '{}' }] } },
    });
  });
  store.close();

  const out = [];
  await exportDatasetCommand({}, { dbPath, env: {}, stdout: { write: (chunk) => out.push(chunk) } });
  const records = out.join('').trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
  assert.equal(records.length, uas.length, 'every session still exported');
  assert.deepEqual(records.map((record) => record.agent).filter(Boolean), [],
    'no SDK, HTTP client or unknown token is recorded as an agent');

  // And an agent name that nobody ran still narrows to nothing.
  const filtered = [];
  await exportDatasetCommand({ agent: 'Anthropic' }, { dbPath, env: {}, stdout: { write: (chunk) => filtered.push(chunk) } });
  assert.equal(filtered.join('').trim(), '');
});

test('dataset export with --output creates an empty file and prints a stderr notice when there are no matching records', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'raytrace-ds-empty-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const outPath = join(dir, 'out.jsonl');
  let errOut = '';
  await exportDatasetCommand({ output: outPath }, { traces: [], env: {}, stderr: { write: (chunk) => { errOut += chunk; } } });
  assert.ok(existsSync(outPath), 'an empty file is written even when no records matched');
  assert.match(errOut, /0 records matched/, 'stderr reports 0 records matched');
});

test('buildDatasetRecords extracts tool call arguments across Chat Completions, Anthropic, Gemini, and OpenCode shapes', () => {
  const records = buildDatasetRecords({
    id: 'turn_provider_args',
    startedAt: '2026-12-11T09:00:00.000Z',
    provider: 'openai',
    model: 'gpt-5',
    events: [
      { exchange_id: 'ex_cc', output_index: 0, title: 'Tool call: Bash', raw: JSON.stringify({ id: 'call_cc', type: 'function', function: { name: 'Bash', arguments: '{"command":"npm test"}' } }) },
      { exchange_id: 'ex_anth', output_index: 0, title: 'Tool call: Read', raw: JSON.stringify({ type: 'tool_use', tool_use_id: 'toolu_1', input: { file_path: 'README.md' } }) },
      { exchange_id: 'ex_gem', output_index: 0, title: 'Tool call: Edit', raw: JSON.stringify({ functionCall: { name: 'Edit', args: { file_path: 'src/app.mjs' } } }) },
      { exchange_id: 'ex_oc', output_index: 0, title: 'Tool call: Bash', raw: JSON.stringify({ type: 'tool', part: { callID: 'oc_1', state: { input: { command: 'ls -la' } } } }) },
    ],
    callVerifications: [
      { call_id: 'call_cc', exchange_id: 'ex_cc', output_index: 0, name: 'Bash', kind: 'command', status: 'completed', exit_code: 0 },
      { call_id: 'toolu_1', exchange_id: 'ex_anth', output_index: 0, name: 'Read', kind: 'file', status: 'in_agent', exit_code: null },
      { call_id: 'gem_synth_0', exchange_id: 'ex_gem', output_index: 0, name: 'Edit', kind: 'file', status: 'in_agent', exit_code: null },
      { call_id: 'oc_1', exchange_id: 'ex_oc', output_index: 0, name: 'Bash', kind: 'command', status: 'completed', exit_code: 0 },
    ],
  });
  assert.deepEqual(records[0].call.arguments, { command: 'npm test' });
  assert.deepEqual(records[1].call.arguments, { file_path: 'README.md' });
  assert.deepEqual(records[2].call.arguments, { file_path: 'src/app.mjs' });
  assert.deepEqual(records[3].call.arguments, { command: 'ls -la' });
});

test('buildDatasetRecords disambiguates repeated call_ids in the same exchange by output_index', () => {
  const [first, second] = buildDatasetRecords({
    id: 'turn_dup_call_id',
    startedAt: '2026-12-11T09:30:00.000Z',
    provider: 'openai',
    model: 'gpt-5',
    events: [
      { exchange_id: 'ex_dup', output_index: 0, title: 'Tool call: Read', raw: JSON.stringify({ call_id: 'dup_1', arguments: '{"file_path":"a.txt"}' }) },
      { exchange_id: 'ex_dup', output_index: 1, title: 'Tool call: Read', raw: JSON.stringify({ call_id: 'dup_1', arguments: '{"file_path":"b.txt"}' }) },
    ],
    callVerifications: [
      { call_id: 'dup_1', exchange_id: 'ex_dup', output_index: 0, name: 'Read', kind: 'file', status: 'in_agent', exit_code: null },
      { call_id: 'dup_1', exchange_id: 'ex_dup', output_index: 1, name: 'Read', kind: 'file', status: 'in_agent', exit_code: null },
    ],
  });
  assert.deepEqual(first.call.arguments, { file_path: 'a.txt' });
  assert.deepEqual(second.call.arguments, { file_path: 'b.txt' });
});
