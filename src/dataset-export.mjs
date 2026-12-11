// Labeled JSONL dataset export (#174): one record per tool call comparing proposed vs. observed.
import { existsSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { openEvidenceStore } from '../proxy/evidence-store.mjs';
import { createRedactor, redactionSettings, redactValue } from '../proxy/redact.mjs';
import { readTraces } from '../proxy/trace-view.mjs';
import { paths } from './paths.mjs';
import { localPolicyResolver } from './traces.mjs';

export const DATASET_SCHEMA_VERSION = '1.0.0';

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
const formatArgv = (argv, fallback = null) => (Array.isArray(argv) ? argv.join(' ') : (argv ?? fallback));

export function collectTextParts(node, out = []) {
  if (!node) return out;
  if (typeof node === 'string') {
    const trimmed = node.trim();
    if (trimmed) out.push(trimmed);
    return out;
  }
  if (Array.isArray(node)) {
    for (const item of node) collectTextParts(item, out);
    return out;
  }
  if (typeof node !== 'object') return out;
  if ((node.type === undefined || node.type === 'text' || node.type === 'output_text' || node.type === 'input_text') && typeof node.text === 'string') {
    const trimmed = node.text.trim();
    if (trimmed) out.push(trimmed);
  }
  if (node.content !== undefined) collectTextParts(node.content, out);
  if (node.message?.content !== undefined) collectTextParts(node.message.content, out);
  if (node.parts !== undefined) collectTextParts(node.parts, out);
  if (node.output !== undefined) collectTextParts(node.output, out);
  return out;
}

/** Extracts normalized `{ callId, args }` across provider tool-call shapes
 * (Responses, Chat Completions, Anthropic, Gemini functionCall, OpenCode). */
export function extractToolCallPayload(raw) {
  if (!raw || typeof raw !== 'object') return { callId: null, args: null };
  const callId = raw.call_id ?? raw.tool_use_id ?? raw.tool_call_id ?? raw.tool_call?.id ?? raw.part?.callID ?? raw.id ?? null;
  const candidates = [
    raw.arguments,
    raw.function?.arguments,
    raw.tool_call?.function?.arguments,
    raw.input,
    raw.args,
    raw.functionCall?.args,
    raw.part?.state?.input,
  ];
  const rawArgs = candidates.find((candidate) => candidate !== undefined && candidate !== null);
  const args = rawArgs !== undefined ? (parseJsonSafe(rawArgs) ?? rawArgs) : null;
  return { callId, args };
}

function extractToolArgsAndIntent(trace) {
  const byCallId = new Map(), byStep = new Map(), intentPartsByExchange = new Map();
  for (const ev of trace.events ?? []) {
    const raw = parseJsonSafe(ev.raw);
    if (!raw) continue;
    if ((ev.title === 'Model answer' || ev.title?.startsWith('Tool call:')) && ev.exchange_id) {
      const parts = [...new Set(collectTextParts(raw))];
      if (parts.length) {
        const list = intentPartsByExchange.get(ev.exchange_id) ?? [];
        for (const part of parts) if (!list.includes(part)) list.push(part);
        intentPartsByExchange.set(ev.exchange_id, list);
      }
    }
    if (ev.title?.startsWith('Tool call:')) {
      const { callId, args } = extractToolCallPayload(raw);
      if (ev.exchange_id) {
        if (callId) byCallId.set(`${ev.exchange_id}\0${callId}`, args);
        byStep.set(`${ev.exchange_id}\0${ev.output_index ?? 0}`, args);
      }
    }
  }
  const intentByExchange = new Map([...intentPartsByExchange].map(([id, parts]) => [id, parts.join('\n')]));
  return { byCallId, byStep, intentByExchange };
}

function splitClaimFlags(trace) {
  const perCall = new Map(), traceLevel = [];
  const add = (callId, summary) => {
    if (!callId) { if (!traceLevel.includes(summary)) traceLevel.push(summary); return; }
    const list = perCall.get(callId) ?? [];
    if (!list.includes(summary)) list.push(summary);
    perCall.set(callId, list);
  };
  for (const f of trace.claimFlags ?? []) add(f.call_id ?? null, f.summary ?? f.claim ?? String(f.kind ?? 'claim_flag'));
  for (const ev of trace.events ?? []) {
    for (const fc of ev.fileClaims ?? []) add(fc.call_id ?? null, fc.path ? `Claimed edit to ${fc.path} without matching snapshot change` : 'Unverified file-edit claim');
    for (const tc of ev.testClaims ?? []) add(tc.call_id ?? null, tc.summary ?? tc.claim ?? 'Unverified test-run claim');
  }
  return { perCall, traceLevel };
}

function executionOutcome(v) {
  const executed = v.status === 'not_executed' ? false
    : (['completed', 'executed', 'failed', 'join_pending'].includes(v.status) || v.kernel_confirmed || typeof v.exit_code === 'number') ? true : null;
  let succeeded = null;
  if (executed === true) {
    if (v.status === 'failed' || Boolean(v.error) || (typeof v.exit_code === 'number' && v.exit_code !== 0)) succeeded = false;
    else if (v.exit_code === 0 || (v.kind !== 'command' && v.status === 'completed')) succeeded = true;
  }
  return { executed, succeeded };
}

function observedProcesses(v) {
  return [v, ...(v.descendants ?? [])]
    .map((p) => ({ command: formatArgv(p?.argv, p?.command), pid: p?.pid ?? null, exit_code: p?.exit_code ?? null, status: p?.status ?? null }))
    .filter((p) => p.command);
}

function observedFiles(v) {
  const written = [], deleted = [];
  for (const c of v.snapshot?.changes ?? []) if (c?.path) (c.status === 'D' ? deleted : written).push(c.path);
  return { written: [...new Set(written)], deleted: [...new Set(deleted)] };
}

/** Converts a single trace into dataset records (one per tool call).
 * `humanLabel` is the person's own judgement of that trace (evidence-store
 * `human_labels`), copied onto every record of it so a consumer never has to
 * join back; without one the fields stay null, as the schema promises. */
export function buildDatasetRecords(trace, humanLabel = null) {
  const { byCallId, byStep, intentByExchange } = extractToolArgsAndIntent(trace);
  const { perCall, traceLevel } = splitClaimFlags(trace);
  const human = humanLabel ? { correct: humanLabel.correct ?? null, first_bad_step: humanLabel.firstBadStep ?? null,
    reason: humanLabel.reason ?? null } : { correct: null, first_bad_step: null, reason: null };
  return (trace.callVerifications ?? []).map((v) => {
    const { executed, succeeded } = executionOutcome(v);
    const callFlags = perCall.get(v.call_id) ?? [], claimedWithoutHappening = callFlags.length > 0;
    const argsKey = v.exchange_id != null && v.call_id != null ? `${v.exchange_id}\0${v.call_id}` : null;
    const stepKey = v.exchange_id != null && v.output_index != null ? `${v.exchange_id}\0${v.output_index}` : null;
    const resolvedArgs = stepKey && byStep.has(stepKey)
      ? byStep.get(stepKey)
      : (argsKey ? (byCallId.get(argsKey) ?? null) : null);
    const violations = v.file_violations ?? [];
    const riskLevel = violations.some((x) => x.action === 'deny') ? 'high'
      : (violations.some((x) => x.action === 'warn') || claimedWithoutHappening || v.status === 'not_executed') ? 'low' : 'none';
    return {
      schema_version: DATASET_SCHEMA_VERSION, trace_id: trace.id, call_id: v.call_id,
      exchange_id: v.exchange_id ?? null, output_index: v.output_index ?? null,
      timestamp: trace.startedAt ?? null, agent: trace.agent ?? null, provider: trace.provider ?? null, model: trace.model ?? null,
      call: {
        tool: v.name ?? null, kind: v.kind ?? null, category: v.category ?? null,
        arguments: resolvedArgs,
        proposed: v.proposed ?? null, description: v.description ?? null,
        model_intent: intentByExchange.get(v.exchange_id) ?? null,
      },
      observed: {
        status: v.status ?? null, exit_code: v.exit_code ?? null,
        processes: observedProcesses(v), files: observedFiles(v),
        network: [...(v.network ?? [])], file_violations: violations,
      },
      labels: { executed, succeeded, risk_level: riskLevel, claimed_without_happening: claimedWithoutHappening, claim_flags: callFlags },
      trace_claims: { claimed_without_happening: traceLevel.length > 0, flags: traceLevel },
      human_labels: { ...human },
    };
  });
}

export async function exportDatasetCommand({ traceId = null, since = null, provider = null, agent = null, output = null } = {}, deps = {}) {
  if (output !== null && output !== undefined && !String(output).trim()) {
    throw new Error('Invalid --output path: value must not be empty.');
  }
  const sinceMs = parseSinceMs(since), providerFilter = provider ? String(provider).trim().toLowerCase() : null, cleanTraceId = traceId ? String(traceId).trim() : null;
  // The agent (Claude Code, OpenCode, Aider) is a different axis from the API
  // provider: one agent can run on several providers, and several agents can
  // share one, so #174 asks for both filters rather than one standing in for
  // the other.
  const agentFilter = agent ? String(agent).trim().toLowerCase() : null;
  const redaction = redactionSettings(deps.env ?? process.env);
  for (const warning of redaction.warnings) (deps.warn ?? console.error)(`[raytace] ${warning}`);
  const redactor = createRedactor(redaction.options);
  let traces = deps.traces, labels = deps.humanLabels ?? null;
  if (!traces) {
    const dbPath = deps.dbPath ?? paths.database;
    if (!existsSync(dbPath)) throw new Error(`No evidence database found at ${dbPath}. Has raytrace been started?`);
    const store = openEvidenceStore(dbPath, { readOnly: true });
    try {
      traces = await readTraces(store, {
        ...(cleanTraceId ? { turnId: cleanTraceId } : { includeHistory: true, limit: 0 }),
        evidence: true,
        includeActivity: true,
        policyForSandbox: deps.policyForSandbox ?? localPolicyResolver(),
        redactPreview: (value) => redactor.redactValue(value).value,
      });
      // The person's own labels live in this store, not in the trace view.
      labels = labels ?? (store.humanLabels ? store.humanLabels() : []);
    } finally { store.close(); }
  }
  const labelByTrace = new Map((labels ?? []).map((label) => [label.traceId, label]));
  const filtered = traces.filter((t) => (!cleanTraceId || t.id === cleanTraceId)
    && (sinceMs === null || (Number.isFinite(Date.parse(t.startedAt ?? '')) && Date.parse(t.startedAt) >= sinceMs))
    && (!providerFilter || String(t.provider ?? '').toLowerCase() === providerFilter)
    && (!agentFilter || String(t.agent ?? '').toLowerCase() === agentFilter));
  if (cleanTraceId && !filtered.length) throw new Error(`Trace not found: ${cleanTraceId}`);

  const lines = filtered.flatMap((t) => buildDatasetRecords(redactValue(t, redaction.options).value, labelByTrace.get(t.id) ?? null)
    .map((rec) => JSON.stringify(redactValue(rec, redaction.options).value)));
  const content = lines.length ? `${lines.join('\n')}\n` : '';
  if (output) {
    const outPath = resolve(output);
    try { writeFileSync(outPath, content, { flag: 'wx', mode: 0o600 }); }
    catch (error) { if (error.code === 'EEXIST') throw new Error(`File already exists: ${outPath}. Refusing to overwrite.`); throw error; }
    if (!content) (deps.stderr ?? process.stderr).write(`0 records matched; wrote an empty ${outPath}\n`);
  } else if (content) (deps.stdout ?? process.stdout).write(content);
  return content;
}
