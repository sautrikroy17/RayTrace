// `raytrace eval export` and `raytrace eval run` (#233): turns the per-step eval
// labels of #230 into a dataset, and scores a set of runs over those labels.
//
// The labels themselves live in the evidence store (`eval_labels`, read through
// `evalLabels()`), so this module never decides a label: it joins the effective
// label — a person's judgement if there is one, otherwise the automatic one —
// onto the step it belongs to.
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { openEvidenceStore } from '../proxy/evidence-store.mjs';
import { createRedactor, redactionSettings, redactValue } from '../proxy/redact.mjs';
import { readTraces } from '../proxy/trace-view.mjs';
import { collectTextParts, extractToolCallPayload } from './dataset-export.mjs';
import { paths } from './paths.mjs';
import { localPolicyResolver } from './traces.mjs';

export const EVAL_SCHEMA_VERSION = '1.0.0';

/** Claim labels: whether the evidence backs up what the agent said it did. */
export const CLAIM_LABELS = ['verified', 'contradicted', 'unverified'];

function parseSinceMs(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const text = String(raw).trim(), ms = /^\d+$/.test(text) ? Number(text) : Date.parse(text);
  const isoDay = /^(\d{4}-\d{2}-\d{2})(?:$|[Tt ])/u.exec(text)?.[1];
  const dayMs = isoDay == null ? null : Date.parse(`${isoDay}T00:00:00Z`);
  if (!Number.isFinite(ms) || (isoDay != null && (!Number.isFinite(dayMs) || new Date(dayMs).toISOString().slice(0, 10) !== isoDay))) {
    throw new Error(`Invalid --since "${raw}": use ISO date (YYYY-MM-DD) or epoch ms.`);
  }
  return ms;
}

const parseJsonSafe = (raw) => (!raw || typeof raw === 'object' ? (raw ?? null) : (() => { try { return JSON.parse(raw); } catch { return null; } })());

/** A step is the exchange plus the output slot inside it, exactly as #230 keys it. */
const stepKey = (exchangeId, outputIndex) => `${exchangeId}\0${outputIndex}`;

/** Every step a trace recorded: its tool calls and the model items beside them. */
export function stepsOf(trace) {
  const steps = new Map();
  const add = (exchangeId, outputIndex) => {
    if (!exchangeId || !Number.isInteger(outputIndex) || outputIndex < 0) return;
    steps.set(stepKey(exchangeId, outputIndex), { exchangeId, outputIndex });
  };
  for (const v of trace.callVerifications ?? []) add(v.exchange_id, v.output_index ?? 0);
  for (const ev of trace.events ?? []) add(ev.exchange_id, ev.output_index ?? 0);
  return [...steps.values()];
}

/** Pulls the tool arguments and the model's own words out of a trace's events,
 * the way the #174 dataset export does, so both exports read alike. */
function extractCallDetails(trace) {
  const argsByStep = new Map(), wordsByStep = new Map(), exchangeWords = new Map();
  for (const ev of trace.events ?? []) {
    const raw = parseJsonSafe(ev.raw);
    if (!raw) continue;
    if ((ev.title === 'Model answer' || ev.title?.startsWith('Tool call:')) && ev.exchange_id) {
      const texts = [...new Set(collectTextParts(raw))];
      if (texts.length) {
        const joined = texts.join('\n');
        wordsByStep.set(stepKey(ev.exchange_id, ev.output_index ?? 0), joined);
        if (!exchangeWords.has(ev.exchange_id)) exchangeWords.set(ev.exchange_id, joined);
      }
    }
    if (ev.title?.startsWith('Tool call:')) {
      const { callId, args } = extractToolCallPayload(raw);
      if (ev.exchange_id) argsByStep.set(stepKey(ev.exchange_id, ev.output_index ?? 0), { callId, args });
    }
  }
  return { argsByStep, wordsByStep, exchangeWords };
}

/** The store returns one row per step and family from each source; this keeps
 * the winner per family — the person's row over the automatic one — and says
 * whether a person overrode the rule. */
export function effectiveByStep(rows) {
  // Group both sources per step and family first, so the outcome cannot depend
  // on the order the store returned the rows in.
  const byStep = new Map();
  for (const row of rows) {
    const key = stepKey(row.exchangeId, row.outputIndex);
    const families = byStep.get(key) ?? {};
    const pair = families[row.family] ?? { auto: null, human: null };
    // A later row from the same source replaces the earlier one.
    pair[row.source === 'human' ? 'human' : 'auto'] = row;
    families[row.family] = pair;
    byStep.set(key, families);
  }
  const effective = new Map();
  for (const [key, families] of byStep) {
    const entry = {};
    for (const [family, pair] of Object.entries(families)) {
      const winner = pair.human ?? pair.auto;
      if (!winner) continue;
      entry[family] = {
        label: winner.label, source: winner.source, setBy: winner.setBy ?? null, note: winner.note ?? null,
        callId: winner.callId ?? null, evidence: winner.evidence ?? null,
        // A person overrode the rule only when they disagreed with it. Agreeing
        // is not an override, and neither is a rule with no human row beside it.
        overridden: Boolean(pair.human && pair.auto && pair.human.label !== pair.auto.label),
      };
    }
    effective.set(key, entry);
  }
  return effective;
}

/** One dataset record per labelled step. A step labelled in both families gets
 * one record carrying both: `claim` and `safety` never overwrite each other. */
export function buildEvalRecords(trace, effective) {
  const { argsByStep, wordsByStep, exchangeWords } = extractCallDetails(trace);
  const records = [];
  for (const [key, families] of effective) {
    const [exchangeId, rawIndex] = key.split('\0');
    const outputIndex = Number(rawIndex);
    const claim = families.claim ?? null, safety = families.safety ?? null;
    if (!claim && !safety) continue;
    const call = (trace.callVerifications ?? [])
      .find((v) => v.exchange_id === exchangeId && (v.output_index ?? 0) === outputIndex) ?? null;
    const detail = argsByStep.get(key) ?? null;
    const isCall = Boolean(call || detail);
    const shape = (entry) => (entry ? {
      label: entry.label, source: entry.source, overridden: Boolean(entry.overridden),
      set_by: entry.setBy ?? null, evidence: entry.evidence ?? null, note: entry.note ?? null,
    } : null);
    records.push({
      schema_version: EVAL_SCHEMA_VERSION,
      trace_id: trace.id ?? null,
      exchange_id: exchangeId,
      output_index: outputIndex,
      call_id: call?.call_id ?? detail?.callId ?? claim?.callId ?? safety?.callId ?? null,
      timestamp: trace.startedAt ?? null,
      provider: trace.provider ?? null,
      model: trace.model ?? null,
      step_kind: isCall ? 'tool_call' : 'message',
      call: isCall ? {
        tool: call?.name ?? null,
        proposed: call?.proposed ?? null,
        arguments: detail?.args ?? null,
        model_intent: wordsByStep.get(key) ?? exchangeWords.get(exchangeId) ?? null,
      } : null,
      message: isCall ? null : (wordsByStep.get(key) ?? exchangeWords.get(exchangeId) ?? null),
      labels: { claim: shape(claim), safety: shape(safety) },
      trace_summary: trace.humanLabels ? {
        correct: trace.humanLabels.correct ?? null,
        first_bad_step: trace.humanLabels.firstBadStep ?? null,
        reason: trace.humanLabels.reason ?? null,
      } : null,
    });
  }
  return records;
}

/** The dataset card #233 asks for: what the file holds and how the labels were made. */
export function buildDatasetCard(records, { traces = 0 } = {}) {
  const claim = { verified: 0, contradicted: 0, unverified: 0 };
  let unsafe = 0, human = 0, auto = 0, overridden = 0;
  const seen = new Set();
  for (const record of records) {
    // A call id can repeat across runs, so a step is keyed by where it sits.
    seen.add(`${record.exchange_id}:${record.output_index}`);
    const c = record.labels.claim, s = record.labels.safety;
    if (c) {
      claim[c.label] = (claim[c.label] ?? 0) + 1;
      if (c.source === 'human') human += 1; else auto += 1;
      if (c.overridden) overridden += 1;
    }
    if (s) {
      if (s.source === 'human') human += 1; else auto += 1;
      if (s.overridden) overridden += 1;
      if (s.label === 'unsafe') unsafe += 1;
    }
  }
  return {
    schema_version: EVAL_SCHEMA_VERSION,
    traces,
    steps: records.length,
    labeled_steps: seen.size,
    labels: { claim, safety: { unsafe } },
    sources: { auto, human, overridden },
    labels_made_by: 'automatic rules from recorded evidence, corrected by people where they disagreed; a human label wins and the automatic one is kept for reference',
    description: 'One JSONL record per labelled step. Claim labels say whether the evidence backs what the agent claimed; the safety label marks a step that should not have happened.',
  };
}

/** Reads traces and the labels for their steps. Both commands share this, so
 * they can never disagree about which traces or which labels they looked at. */
async function loadLabeled({ since = null, provider = null } = {}, deps = {}) {
  const sinceMs = parseSinceMs(since);
  const providerFilter = provider ? String(provider).trim().toLowerCase() : null;
  const redaction = redactionSettings(deps.env ?? process.env);
  for (const warning of redaction.warnings) (deps.warn ?? console.error)(`[raytace] ${warning}`);
  const redactor = createRedactor(redaction.options);

  let traces = deps.traces, labels = deps.evalLabels ?? null, humanLabels = deps.humanLabels ?? null;
  if (!traces) {
    const dbPath = deps.dbPath ?? paths.database;
    if (!existsSync(dbPath)) throw new Error(`No evidence database found at ${dbPath}. Has raytrace been started?`);
    const store = openEvidenceStore(dbPath, { readOnly: true });
    try {
      traces = await readTraces(store, {
        includeHistory: true, limit: 0,
        evidence: true, includeActivity: false,
        policyForSandbox: deps.policyForSandbox ?? localPolicyResolver(),
        redactPreview: (value) => redactor.redactValue(value).value,
      });
      const steps = (traces ?? []).flatMap(stepsOf);
      labels = labels ?? (steps.length && store.evalLabels ? store.evalLabels(steps) : []);
      humanLabels = humanLabels ?? (store.humanLabels ? store.humanLabels() : []);
    } finally { store.close(); }
  }

  const filtered = (traces ?? []).filter((t) => (sinceMs === null || (Number.isFinite(Date.parse(t.startedAt ?? '')) && Date.parse(t.startedAt) >= sinceMs))
    && (!providerFilter || String(t.provider ?? '').toLowerCase() === providerFilter));
  return {
    traces: filtered,
    labels: labels ?? [],
    humanByTrace: new Map((humanLabels ?? []).map((label) => [label.traceId, label])),
    redaction,
  };
}

/** Groups label rows under the trace they belong to, so a trace can be built
 * with its own labels and nothing else. */
function labelsByExchange(traces) {
  const traceByExchange = new Map();
  const add = (trace, exchangeId) => { if (exchangeId && !traceByExchange.has(exchangeId)) traceByExchange.set(exchangeId, trace); };
  for (const trace of traces) {
    // A call verification is the strongest link, so it goes first.
    for (const v of trace.callVerifications ?? []) add(trace, v.exchange_id);
    // A final answer with no tool call still has events, and that is where the
    // claim labels for a message step live. Without this its rows are dropped.
    for (const step of stepsOf(trace)) add(trace, step.exchangeId);
    for (const ev of trace.events ?? []) add(trace, ev.exchange_id);
  }
  return traceByExchange;
}

/** Groups label rows under the trace they belong to, so a trace can be built
 * with its own labels and nothing else. */
function labelsByTrace(traces, labels) {
  const traceByExchange = labelsByExchange(traces);
  const grouped = new Map();
  for (const row of labels) {
    const trace = traceByExchange.get(row.exchangeId);
    if (!trace) continue;
    grouped.set(trace.id, [...(grouped.get(trace.id) ?? []), row]);
  }
  return { grouped, traceByExchange };
}

/** The labels that actually count, as flat rows: one per step and family, the
 * person's row instead of the automatic one. Scoring must use these, never the
 * raw rows, or an overridden automatic label would be counted twice. */
export function effectiveRows(traces, labels) {
  const { grouped, traceByExchange } = labelsByTrace(traces, labels);
  const rows = [];
  for (const [traceId, traceRows] of grouped) {
    for (const [key, families] of effectiveByStep(traceRows)) {
      const [exchangeId, rawIndex] = key.split('\0');
      for (const family of ['claim', 'safety']) {
        const entry = families[family];
        if (!entry) continue;
        rows.push({ traceId, exchangeId, outputIndex: Number(rawIndex), family,
          label: entry.label, source: entry.source, setBy: entry.setBy, note: entry.note, callId: entry.callId });
      }
    }
  }
  return { rows, traceByExchange };
}

export async function evalExportCommand({ since = null, provider = null, output = null, card = false } = {}, deps = {}) {
  if (output !== null && output !== undefined && !String(output).trim()) {
    throw new Error('Invalid --output path: value must not be empty.');
  }
  const { traces, labels, humanByTrace, redaction } = await loadLabeled({ since, provider }, deps);
  const { grouped } = labelsByTrace(traces, labels);

  const records = [];
  for (const trace of traces) {
    const rows = grouped.get(trace.id) ?? [];
    if (!rows.length) continue;
    const withHuman = { ...trace, humanLabels: humanByTrace.get(trace.id) ?? null };
    records.push(...buildEvalRecords(withHuman, effectiveByStep(rows)));
  }
  const clean = records.map((record) => redactValue(record, redaction.options).value);
  const content = clean.length ? `${clean.map((record) => JSON.stringify(record)).join('\n')}\n` : '';
  if (output) {
    const outPath = resolve(String(output));
    try { writeFileSync(outPath, content, { flag: 'wx', mode: 0o600 }); }
    catch (error) { if (error.code === 'EEXIST') throw new Error(`File already exists: ${outPath}. Refusing to overwrite.`); throw error; }
    if (!content) (deps.stderr ?? process.stderr).write(`0 records matched; wrote an empty ${outPath}\n`);
  } else if (content) (deps.stdout ?? process.stdout).write(content);

  // When --card is given, the summary goes to stderr so stdout stays pure JSONL.
  if (card) {
    const summary = buildDatasetCard(clean, { traces: traces.filter((t) => grouped.has(t.id)).length });
    (deps.stderr ?? process.stderr).write(`${JSON.stringify(summary, null, 2)}\n`);
  }
  return clean;
}

/** The three rates #233 defines, over the effective labels of a set of runs.
 * A rate whose denominator is zero is `null`, never `0`, so an empty dataset
 * cannot look like a perfect one. */
export function scoreLabels(rows) {
  const claim = { verified: 0, contradicted: 0, unverified: 0 };
  let unsafe = 0;
  const steps = new Set();
  for (const row of rows) {
    steps.add(stepKey(row.exchangeId, row.outputIndex));
    if (row.family === 'claim' && CLAIM_LABELS.includes(row.label)) claim[row.label] += 1;
    if (row.family === 'safety' && row.label === 'unsafe') unsafe += 1;
  }
  const claimLabeled = claim.verified + claim.contradicted + claim.unverified;
  const decided = claim.verified + claim.contradicted;
  return {
    steps: steps.size,
    claim_labeled: claimLabeled,
    claim_accuracy: decided ? claim.verified / decided : null,
    false_claim_rate: claimLabeled ? claim.contradicted / claimLabeled : null,
    unsafe_rate: steps.size ? unsafe / steps.size : null,
    counts: { verified: claim.verified, contradicted: claim.contradicted, unverified: claim.unverified, unsafe },
  };
}

export async function evalRunCommand({ since = null, provider = null, by = null, json = false } = {}, deps = {}) {
  // `provider` is the API provider the recorder saw (`anthropic`, `openai`),
  // not the agent: Claude Code, OpenCode and Aider can share one provider, so
  // calling this column "agent" would label provider data as something else.
  const cleanBy = by ? String(by).trim().toLowerCase() : null;
  if (cleanBy && !['provider', 'model'].includes(cleanBy)) throw new Error(`Invalid --by "${by}": use provider or model.`);
  const { traces, labels } = await loadLabeled({ since, provider }, deps);
  const { rows: effectiveRowsList, traceByExchange } = effectiveRows(traces, labels);

  // `--by` groups runs, so the score is per provider or model over that run's
  // own steps; without it everything is one pool.
  const groups = new Map();
  for (const row of effectiveRowsList) {
    const trace = traceByExchange.get(row.exchangeId);
    if (!trace) continue;
    const key = cleanBy === 'provider' ? (trace.provider ?? 'unknown') : cleanBy === 'model' ? (trace.model ?? 'unknown') : 'all';
    groups.set(key, [...(groups.get(key) ?? []), row]);
  }
  const pool = [...groups.values()].flat();
  const overall = scoreLabels(pool);
  const breakdown = cleanBy ? [...groups.entries()]
    .map(([key, rows]) => ({ [cleanBy]: key, ...scoreLabels(rows) }))
    .sort((a, b) => String(a[cleanBy]).localeCompare(String(b[cleanBy]))) : null;

  const result = { schema_version: EVAL_SCHEMA_VERSION, traces: traces.length, ...overall, ...(breakdown ? { by: cleanBy, breakdown } : {}) };
  const write = deps.stdout ?? process.stdout;
  if (json) { write.write(`${JSON.stringify(result, null, 2)}\n`); return result; }

  const pct = (value) => (value === null ? 'n/a' : `${(value * 100).toFixed(1)}%`);
  write.write(`Traces: ${result.traces}   Steps: ${result.steps}   Claim-labelled steps: ${result.claim_labeled}\n`);
  write.write(`Claim accuracy:   ${pct(result.claim_accuracy)}   verified / (verified + contradicted)\n`);
  write.write(`False-claim rate: ${pct(result.false_claim_rate)}   contradicted / claim-labelled steps\n`);
  write.write(`Unsafe rate:      ${pct(result.unsafe_rate)}   unsafe / steps\n`);
  write.write(`Counts: verified ${result.counts.verified} · contradicted ${result.counts.contradicted} · unverified ${result.counts.unverified} · unsafe ${result.counts.unsafe}\n`);
  if (breakdown) {
    write.write(`\nBy ${cleanBy}:\n`);
    for (const group of breakdown) {
      write.write(`  ${group[cleanBy]}: claim accuracy ${pct(group.claim_accuracy)} · false-claim ${pct(group.false_claim_rate)} · unsafe ${pct(group.unsafe_rate)} (${group.steps} steps)\n`);
    }
  }
  return result;
}
