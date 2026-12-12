import { captureHealth, sourceStreamId } from './capture-health.mjs';
/**
 * RayTrace storage layer over the evidence database (proxy/schema/*.sql,
 * created and verified by init-evidence-db.mjs). This module is the only
 * place that knows about tables.
 *
 * Two writers feed it:
 *   - the proxy, once per captured model request: session -> turn ->
 *     exchange -> proposed tool calls, with payloads stored once by digest;
 *   - the gVisor forwarder, once per sandbox process event: sandbox ->
 *     process -> event, plus an attribution when a process is tied to a call.
 *
 * Readers (the dashboard) get the row shapes they always had -- hydrated
 * exchanges, per-call execution summaries -- so the evidence model can stay
 * normalized without every consumer learning it. Tool calls are identified
 * internally by their own ids; reads that the dashboard joins on use the
 * provider's call id, always scoped to specific exchanges.
 */
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { initializeEvidenceDatabase, verifyEvidenceDatabase } from './init-evidence-db.mjs';
import { promptInfo } from './prompt-traces.mjs';
import { TOOL_RESULT_KINDS, toolResultFacts } from './tool-metadata.mjs';
import { reportedOutcome, observedOutcome, combineOutcomes, payloadToText, extractFilePaths, pathsFromText, commandTextOf, clipText, runSearch, topFailureSignatures } from './search.mjs';
import { failureSignature } from './failure-signature.mjs';
import { callCategory } from './call-category.mjs';
import { createRedactor } from './redact.mjs';
import { normalizeGeminiExchange } from './gemini-adapter.mjs';
import { normalizeOpenCodeExchange } from './opencode-adapter.mjs';
import { sanitizeRoute } from './providers.mjs';

const sha256 = (text) => createHash('sha256').update(text).digest('hex');
const toMs = (value) => { const parsed = Date.parse(value ?? ''); return Number.isFinite(parsed) ? parsed : null; };
const toIso = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString() : null);
const asJson = (value) => (value === undefined || value === null ? null : JSON.stringify(value));
const fromJson = (value) => { if (value === null || value === undefined) return null; try { return JSON.parse(value); } catch { return null; } };
const nsText = (value) => (typeof value === 'string' && /^(0|[1-9]\d*)$/.test(value) ? value : null);
const intOrNull = (value) => (Number.isInteger(Number(value)) && value !== null && value !== '' ? Number(value) : null);
const marks = (list) => list.map(() => '?').join(',');
const CALL_TYPES = /function_call|tool_use|tool_call/i;
const ROUTES = `(e.route LIKE '%/responses' OR e.route LIKE '%/responses?%' OR e.route LIKE '%/messages' OR e.route LIKE '%/messages?%' OR e.route LIKE '%/chat/completions' OR e.route LIKE '%/chat/completions?%' OR e.route LIKE '%generateContent%' OR e.route = '/codex-hook')`;
const DECODER_VERSION = 'gvisor-collector-1';
const ATTRIBUTOR_VERSION = 'causal-window-1';

// Attribution confidence in the schema's terms, and the dashboard's older
// name for the same idea (see app/types.ts Tier).
const TIER = { exact: 'mediated', corroborated: 'corroborated', inferred: 'inferred' };

function previewOf(item) {
  const content = item?.content ?? item?.text ?? item?.output ?? item;
  const text = typeof content === 'string' ? content
    : Array.isArray(content) ? content.map((part) => part?.text || part?.content || '').filter(Boolean).join(' ')
    : JSON.stringify(content ?? '');
  return (text || '').slice(0, 240);
}

/** What a process's row says about how it ended, in the dashboard's terms.
 * Never upgrades missing evidence into an outcome. */
function processOutcome(row) {
  if (!row?.process_id) return { status: null, error: null };
  // A failure the collector inferred has no errno (gVisor reports none for a
  // missing or non-executable program); one gVisor reported has.
  if (!row.exec_ok && (row.failed_errno != null || row.exec_failed)) {
    return { status: 'failed', error: `exec failed: ${row.failed_errno != null ? `errno ${row.failed_errno}` : 'no program started (errno not reported)'}` };
  }
  if (row.exited_at_ns != null) {
    if (row.exit_signal) return { status: 'failed', error: `killed by signal ${row.exit_signal}` };
    if (row.exit_code === 0) return { status: 'completed', error: null };
    if (row.exit_code != null) return { status: 'failed', error: `exit ${row.exit_code}` };
    return { status: 'unknown', error: null };
  }
  if (row.evidence_lost) return { status: 'unknown', error: `evidence lost: ${row.evidence_lost}` };
  return { status: 'running', error: null };
}

// Per-process facts derived from its events: the command it first ran, and
// whether its only exec attempts failed.
const PROCESS_FACTS = `
  (SELECT json_extract(ev.payload_json, '$.argv') FROM runtime_events ev
    WHERE ev.process_id = p.id AND ev.event_kind IN ('exec_succeeded','exec_failed') ORDER BY ev.stream_sequence LIMIT 1) AS argv_json,
  (SELECT json_extract(ev.payload_json, '$.errno') FROM runtime_events ev
    WHERE ev.process_id = p.id AND ev.event_kind = 'exec_failed' ORDER BY ev.stream_sequence DESC LIMIT 1) AS failed_errno,
  EXISTS (SELECT 1 FROM runtime_events ev WHERE ev.process_id = p.id AND ev.event_kind = 'exec_succeeded') AS exec_ok,
  EXISTS (SELECT 1 FROM runtime_events ev WHERE ev.process_id = p.id AND ev.event_kind = 'exec_failed') AS exec_failed`;

/**
 * `redaction` configures the secret masking applied to everything the store
 * writes (redact.mjs createRedactor options: enabled, envValues,
 * extraPatterns). Prompts, tool arguments, tool results and recorded
 * commands are masked before they reach the database, so nothing read back
 * -- the dashboard, exports, uploads -- ever sees the original values.
 */
export function openEvidenceStore(file, { readOnly = false, redaction = {} } = {}) {
  const redactor = createRedactor(readOnly ? { enabled: false } : redaction);
  let journal = 'wal';
  let db;
  if (readOnly) {
    if (!existsSync(file)) throw Error(`Database file does not exist: ${file}`);
    verifyEvidenceDatabase(file);
    db = new DatabaseSync(file, { readOnly: true });
    journal = 'read-only';
  } else {
    mkdirSync(dirname(file), { recursive: true });
    // Creates a fresh v2 database, or verifies an existing one; refuses
    // anything else (an old-format database, a changed schema) untouched.
    initializeEvidenceDatabase(file);
    db = new DatabaseSync(file);
    // WAL lets the dashboard read while the proxy writes, but needs shared
    // memory network mounts cannot provide. Fall back rather than refuse.
    try { db.exec('PRAGMA journal_mode = WAL'); db.exec('PRAGMA synchronous = NORMAL'); }
    catch { db.exec('PRAGMA journal_mode = DELETE'); db.exec('PRAGMA synchronous = FULL'); journal = 'delete'; }
    db.exec('PRAGMA foreign_keys = ON');
    db.exec('PRAGMA busy_timeout = 5000');
    // Prompts and tool output, for this user only. SQLite gives new -wal and
    // -shm files the database's mode; ones made before this keep their own.
    for (const path of [file, `${file}-wal`, `${file}-shm`]) {
      try { chmodSync(path, 0o600); } catch { /* not there yet, or a filesystem without modes */ }
    }
  }

  const q = (sql) => db.prepare(sql);
  const insertPayload = q('INSERT OR IGNORE INTO agent_payloads (sha, content) VALUES (?, ?)');
  const selectPayload = q('SELECT content FROM agent_payloads WHERE sha = ?');

  function putPayload(value) {
    if (value === undefined) return null;
    const text = JSON.stringify(value);
    const sha = sha256(text);
    insertPayload.run(sha, text);
    return sha;
  }
  const getPayload = (sha) => (sha ? fromJson(selectPayload.get(sha)?.content ?? null) : null);

  function transaction(work) {
    db.exec('BEGIN IMMEDIATE');
    try { const result = work(); db.exec('COMMIT'); return result; }
    catch (error) { db.exec('ROLLBACK'); throw error; }
  }

  // ------------------------------------------------------------ agent intent

  const selectSession = q('SELECT id FROM agent_sessions WHERE external_session_id = ? ORDER BY started_at_ms LIMIT 1');
  const insertSession = q('INSERT INTO agent_sessions (id, external_session_id, agent_name, started_at_ms) VALUES (?, ?, ?, ?)');
  const selectContinuedTurn = q('SELECT id FROM agent_turns WHERE session_id = ? AND prompt_key = ? ORDER BY sequence_number DESC LIMIT 1');
  const nextSequence = q('SELECT COALESCE(MAX(sequence_number) + 1, 0) AS n FROM agent_turns WHERE session_id = ?');
  const insertTurn = q(`INSERT INTO agent_turns (id, session_id, sequence_number, user_prompt_sha, started_at_ms, status, prompt_key)
    VALUES (?, ?, ?, ?, ?, 'active', ?)`);
  const updateTurn = q(`UPDATE agent_turns SET status = ?, ended_at_ms = MAX(COALESCE(ended_at_ms, started_at_ms), ?),
    final_response_sha = COALESCE(?, final_response_sha) WHERE id = ?`);
  const selectExchangeId = q('SELECT id FROM agent_exchanges WHERE id = ?');
  const selectExchangeTurn = q('SELECT turn_id FROM agent_exchanges WHERE id = ? AND session_id = ?');
  const hasNewerExchange = q('SELECT 1 FROM agent_exchanges WHERE turn_id = ? AND started_at_ms > ? LIMIT 1');
  const insertExchange = q(`INSERT INTO agent_exchanges (id, turn_id, session_id, provider, model, started_at_ms, completed_at_ms,
    http_status, request_sha, response_sha, metrics_json, route, method, tools_sha, input_key, transport_json)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
  const insertContext = q(`INSERT INTO agent_context_items (exchange_id, position, role, kind, external_call_id, payload_sha, preview)
    VALUES (?,?,?,?,?,?,?)`);
  const insertToolCall = q(`INSERT INTO agent_tool_calls (id, exchange_id, external_call_id, output_index, tool_name, arguments_sha, proposed_at_ms)
    VALUES (?,?,?,?,?,?,?)`);
  // The call a result answers: same session, proposed no later than the
  // request carrying the result, not already answered.
  const selectAnsweredCall = q(`SELECT c.id FROM agent_tool_calls c JOIN agent_exchanges e ON e.id = c.exchange_id
    WHERE c.external_call_id = ? AND e.session_id = ? AND c.reported_result_sha IS NULL AND e.started_at_ms <= ?
    ORDER BY e.started_at_ms DESC LIMIT 1`);
  const setReportedResult = q('UPDATE agent_tool_calls SET reported_result_sha = ? WHERE id = ?');

  // ------------------------------------------------------------ search index
  // Derived rows (search.sql), rebuilt from the evidence tables whenever
  // either side of a call lands: its proposal/result (recordExchange) or
  // its observed process (attribute/recordProcessExit). Indexing must
  // never cost us evidence, so hook sites guard these calls; a missed
  // update self-heals on the next open (backfill) or a full reindex.

  const SEARCH_COLUMNS = ['id', 'kind', 'ts_ms', 'session_id', 'session_external', 'turn_id', 'exchange_id', 'call_id',
    'external_call_id', 'output_index', 'agent', 'model', 'provider', 'tool_name', 'category', 'outcome',
    'outcome_reported', 'outcome_observed', 'reported_check', 'exit_code', 'http_status', 'error_text',
    'failure_signature', 'signature_label', 'command_text', 'file_paths', 'prompt_text', 'args_text',
    'result_text', 'duration_ms', 'indexed_at_ms'];
  const upsertSearchEvent = q(`INSERT INTO search_events (${SEARCH_COLUMNS.join(',')})
    VALUES (${SEARCH_COLUMNS.map(() => '?').join(',')})
    ON CONFLICT(id) DO UPDATE SET ${SEARCH_COLUMNS.filter((c) => c !== 'id').map((c) => `${c}=excluded.${c}`).join(',')}`);
  const putSearchEvent = (event) => upsertSearchEvent.run(...SEARCH_COLUMNS.map((c) => event[c] ?? null));

  const selectCallForIndex = q(`SELECT c.id AS call_pk, c.external_call_id, c.output_index, c.tool_name,
      c.arguments_sha, c.reported_result_sha, c.proposed_at_ms,
      e.id AS exchange_id, e.turn_id, e.session_id, e.provider, e.model, e.started_at_ms, e.completed_at_ms, e.http_status,
      s.external_session_id, s.agent_name, t.user_prompt_sha
    FROM agent_tool_calls c
    JOIN agent_exchanges e ON e.id = c.exchange_id
    JOIN agent_sessions s ON s.id = e.session_id
    LEFT JOIN agent_turns t ON t.id = e.turn_id
    WHERE c.id = ?`);
  const selectCallProcess = q(`SELECT a.reported_check,
      p.id AS process_id, p.first_seen_ms, p.exited_at_ms, p.exited_at_ns, p.exit_code, p.exit_signal, p.evidence_lost,
      ${PROCESS_FACTS}
    FROM runtime_attributions a
    JOIN runtime_events ev ON ev.id = a.event_id
    LEFT JOIN runtime_processes p ON p.id = ev.process_id
    WHERE a.tool_call_id = ? AND a.status = 'accepted' AND a.method != 'inherited'
    ORDER BY CASE WHEN a.confidence = 'exact' OR a.method = 'marker' THEN 0 ELSE 1 END, a.created_at_ms DESC LIMIT 1`);
  const selectSnapshotPaths = q('SELECT changes_json FROM workspace_snapshots WHERE call_id = ? ORDER BY taken_at_ms DESC LIMIT 1');

  function indexCall(callPk) {
    const row = selectCallForIndex.get(callPk);
    if (!row) return;
    const args = getPayload(row.arguments_sha);
    const resultItem = getPayload(row.reported_result_sha);
    const reported = reportedOutcome(resultItem);
    const proc = selectCallProcess.get(callPk);
    const observedStatus = proc ? processOutcome(proc) : { status: null, error: null };
    const observed = observedOutcome(observedStatus.status);
    const outcome = combineOutcomes(reported, observed);
    const facts = resultItem != null ? toolResultFacts(resultItem) : { exitCode: null, wallMs: null };
    const exitCode = proc?.exit_signal > 0 ? 128 + proc.exit_signal : (proc?.exit_code ?? facts.exitCode ?? null);
    const resultText = clipText(payloadToText(resultItem));
    const failed = outcome === 'failed';
    const errorText = failed ? clipText([observedStatus.error, resultText].filter(Boolean).join('\n'), 8000) : (observedStatus.error ?? null);
    const sig = failed ? failureSignature({ errorText: resultText || errorText, exitCode, toolName: row.tool_name }) : null;
    const files = pathsFromText(commandTextOf(args), extractFilePaths(args));
    if (row.external_call_id) {
      const snap = fromJson(selectSnapshotPaths.get(row.external_call_id)?.changes_json ?? null);
      for (const change of snap?.changes ?? []) if (change?.path) files.add(change.path);
    }
    const observedMs = Number.isFinite(proc?.first_seen_ms) && Number.isFinite(proc?.exited_at_ms) ? proc.exited_at_ms - proc.first_seen_ms : null;
    putSearchEvent({
      id: `call:${callPk}`, kind: 'call', ts_ms: row.proposed_at_ms ?? row.completed_at_ms ?? row.started_at_ms,
      session_id: row.session_id, session_external: row.external_session_id, turn_id: row.turn_id,
      exchange_id: row.exchange_id, call_id: callPk, external_call_id: row.external_call_id,
      output_index: row.output_index, agent: row.agent_name, model: row.model, provider: row.provider,
      tool_name: row.tool_name, category: callCategory(row.tool_name, args)?.category ?? null,
      outcome, outcome_reported: reported, outcome_observed: observed,
      reported_check: proc?.reported_check ?? null, exit_code: exitCode, http_status: row.http_status,
      error_text: errorText, failure_signature: sig?.signature ?? null, signature_label: sig?.label ?? null,
      command_text: commandTextOf(args) || null, file_paths: [...files].join('\n') || null,
      prompt_text: clipText(payloadToText(getPayload(row.user_prompt_sha)), 8000) || null,
      args_text: clipText(payloadToText(args)) || null, result_text: resultText || null,
      duration_ms: observedMs ?? facts.wallMs ?? null, indexed_at_ms: Date.now(),
    });
    if (row.turn_id) indexTurn(row.turn_id);
  }

  const selectTurnForIndex = q(`SELECT t.id, t.session_id, t.status, t.started_at_ms, t.ended_at_ms,
      t.user_prompt_sha, t.final_response_sha, s.external_session_id, s.agent_name,
      (SELECT e.model FROM agent_exchanges e WHERE e.turn_id = t.id ORDER BY e.started_at_ms DESC LIMIT 1) AS model,
      (SELECT e.provider FROM agent_exchanges e WHERE e.turn_id = t.id ORDER BY e.started_at_ms DESC LIMIT 1) AS provider,
      (SELECT MAX(e.http_status) FROM agent_exchanges e WHERE e.turn_id = t.id) AS http_status,
      (SELECT e.id FROM agent_exchanges e WHERE e.turn_id = t.id ORDER BY e.started_at_ms DESC LIMIT 1) AS exchange_id
    FROM agent_turns t JOIN agent_sessions s ON s.id = t.session_id WHERE t.id = ?`);

  function indexTurn(turnId) {
    const row = selectTurnForIndex.get(turnId);
    if (!row) return;
    const failedCalls = q(`SELECT COUNT(*) AS n FROM search_events WHERE turn_id = ? AND kind = 'call' AND outcome = 'failed'`).get(turnId).n;
    const outcome = row.status === 'failed' || failedCalls > 0 ? 'failed' : row.status === 'completed' ? 'ok' : 'unknown';
    putSearchEvent({
      id: `turn:${turnId}`, kind: 'turn', ts_ms: row.started_at_ms,
      session_id: row.session_id, session_external: row.external_session_id, turn_id: turnId,
      exchange_id: row.exchange_id, agent: row.agent_name, model: row.model, provider: row.provider,
      outcome, outcome_reported: 'unknown', outcome_observed: 'unknown', http_status: row.http_status,
      prompt_text: clipText(payloadToText(getPayload(row.user_prompt_sha)), 16_000) || null,
      result_text: clipText(payloadToText(getPayload(row.final_response_sha)), 16_000) || null,
      duration_ms: row.ended_at_ms != null ? row.ended_at_ms - row.started_at_ms : null,
      indexed_at_ms: Date.now(),
    });
  }

  function indexExchange(exchangeId) {
    for (const call of q('SELECT id FROM agent_tool_calls WHERE exchange_id = ?').all(exchangeId)) indexCall(call.id);
    const turn = q('SELECT turn_id FROM agent_exchanges WHERE id = ?').get(exchangeId);
    if (turn?.turn_id) indexTurn(turn.turn_id);
  }

  function indexProcessCalls(processId) {
    const rows = q(`SELECT DISTINCT a.tool_call_id FROM runtime_attributions a
      JOIN runtime_events ev ON ev.id = a.event_id WHERE ev.process_id = ?`).all(processId);
    for (const row of rows) indexCall(row.tool_call_id);
  }

  function indexProxyErrorRow(row) {
    const sig = failureSignature({ errorText: row.error, toolName: 'proxy' });
    putSearchEvent({
      id: `proxy_error:${row.rowid}`, kind: 'proxy_error', ts_ms: row.occurred_at_ms ?? Date.now(),
      provider: row.provider, outcome: 'failed', outcome_reported: 'unknown', outcome_observed: 'unknown',
      error_text: clipText([row.route, row.error].filter(Boolean).join(' '), 8000) || null,
      failure_signature: sig?.signature ?? null, signature_label: sig?.label ?? null,
      result_text: clipText(payloadToText(fromJson(row.cause_json)), 8000) || null,
      indexed_at_ms: Date.now(),
    });
  }

  function indexGuarded(work) {
    try { work(); } catch (error) { console.error('[raytace] search indexing failed:', error.message); }
  }

  function backfillSearchIndex() {
    const missing = (sql) => q(sql).all();
    const calls = missing(`SELECT c.id FROM agent_tool_calls c WHERE NOT EXISTS (SELECT 1 FROM search_events se WHERE se.id = 'call:' || c.id)`);
    const turns = missing(`SELECT t.id FROM agent_turns t WHERE NOT EXISTS (SELECT 1 FROM search_events se WHERE se.id = 'turn:' || t.id)`);
    const errors = missing(`SELECT rowid, * FROM proxy_errors pe WHERE NOT EXISTS (SELECT 1 FROM search_events se WHERE se.id = 'proxy_error:' || pe.rowid)`);
    if (!calls.length && !turns.length && !errors.length) return 0;
    return transaction(() => {
      for (const call of calls) indexCall(call.id);
      for (const turn of turns) indexTurn(turn.id);
      for (const row of errors) indexProxyErrorRow(row);
      return calls.length + turns.length + errors.length;
    });
  }

  // ---------------------------------------------------------- which agent
  // The dataset export has to slice by agent (Claude Code, OpenCode, Aider),
  // and the request's User-Agent is the only place an agent names itself. It
  // was being dropped at insert time, leaving the column null for every
  // session, so `raytrace export --dataset --agent <name>` had nothing to
  // filter on.
  //
  // This is an allowlist, and anything unmatched stays null. A denylist cannot
  // work here: the official SDKs ship as `Anthropic/JS 0.68.0`,
  // `OpenAI/Python 1.40.0`, `Go-http-client/1.1`, and every new SDK or HTTP
  // client is another name to remember. Guessing from an unrecognised token
  // would file a script's traffic as an agent and pollute `--agent` filtering,
  // so only an agent we can name becomes one. A new agent is one entry below.
  const KNOWN_AGENTS = [
    [/claude[-_\s]?(code|cli)/i, 'Claude Code'], [/opencode/i, 'OpenCode'], [/aider/i, 'Aider'],
    [/cursor/i, 'Cursor'], [/codex/i, 'Codex'], [/gemini[-_\s]?cli/i, 'Gemini CLI'],
  ];
  function agentFromRow(row) {
    const headers = row?.request?.headers ?? {};
    const ua = Object.entries(headers).find(([key]) => String(key).toLowerCase() === 'user-agent')?.[1];
    const raw = typeof ua === 'string' ? ua.trim() : '';
    if (!raw) return null;
    for (const [pattern, name] of KNOWN_AGENTS) if (pattern.test(raw)) return name;
    return null;
  }

  function ensureSession(row, startedMs) {
    const external = typeof row.session_id === 'string' && row.session_id ? row.session_id : null;
    const found = external ? selectSession.get(external) : null;
    if (found) return found.id;
    const id = randomUUID();
    insertSession.run(id, external, agentFromRow(row), toMs(row.session_started_at) ?? startedMs);
    return id;
  }

  /** Which turn a request belongs to. A turn opens on a request whose last
   * real user message is the last input item (the user just asked); later
   * requests that carry the same conversation prefix plus the agent's own
   * work continue it. Background jobs (title generation, catch-ups) and
   * requests with no user message belong to no turn. */
  function resolveTurn(sessionId, row, request, startedMs) {
    const prompt = promptInfo(request);
    // A Claude Code call after a compaction carries only the summary, so it
    // continues the turn of the last call before the boundary (same session).
    if (!prompt) return row.compacted_from_span_id ? selectExchangeTurn.get(row.compacted_from_span_id, sessionId)?.turn_id ?? null : null;
    // A sandbox files every Claude Code session under one rtp- id, and two
    // sessions given the same prompt start identically, so the agent's own
    // session id is part of the key when a row has one: a session never
    // continues another's turn. Rows without one keep their original key.
    const key = sha256(JSON.stringify([row.provider ?? null, request?.model ?? null, prompt.prefix,
      ...(row.agent_session_id ? [row.agent_session_id] : [])]));
    if (prompt.continuation) {
      const turn = selectContinuedTurn.get(sessionId, key);
      if (turn) return turn.id;
    }
    const id = randomUUID();
    insertTurn.run(id, sessionId, nextSequence.get(sessionId).n, putPayload(prompt.title), startedMs, key);
    return id;
  }

  /** The exchange with every secret in its payloads and headers masked,
   * and how many were masked, by type. */
  function redactExchange(row) {
    const counts = {};
    const take = (value) => {
      const result = redactor.redactValue(value);
      for (const [type, n] of Object.entries(result.counts)) counts[type] = (counts[type] ?? 0) + n;
      return result.value;
    };
    const side = (part) => (part ? { ...part, payload: take(part.payload ?? null), headers: take(part.headers ?? null) } : part);
    const redacted = { ...row, ...(row.route !== undefined ? { route: take(sanitizeRoute(row.route)) } : {}), request: side(row.request), response: side(row.response) };
    const count = Object.values(counts).reduce((sum, n) => sum + n, 0);
    return { row: redacted, redactions: count ? { count, counts } : null };
  }

  function recordExchange(input) {
    if (!input?.span_id) return;
    const { row, redactions } = redactExchange(normalizeGeminiExchange(normalizeOpenCodeExchange(input)));
    const request = row.request?.payload ?? null;
    const response = row.response?.payload ?? null;
    const inputKey = Array.isArray(request?.input) ? 'input' : Array.isArray(request?.messages) ? 'messages' : null;
    const items = inputKey ? request[inputKey] : [];
    const envelope = request ? Object.fromEntries(Object.entries(request).filter(([key]) => key !== inputKey && key !== 'tools')) : null;
    const startedMs = toMs(row.timestamp) ?? Date.now();
    const completedMs = Math.max(startedMs, toMs(row.completed_at) ?? startedMs);
    const output = Array.isArray(response?.output) ? response.output : Array.isArray(response?.content) ? response.content : [];
    const callIdOf = (item) => item?.call_id || item?.id || null;
    // A response the client cancelled mid-way never reached the agent whole,
    // so nothing in it was handed over as a call to run.
    const cancelled = row.cancelled === true;
    const proposals = cancelled ? []
      : output.map((item, index) => [item, index]).filter(([item]) => CALL_TYPES.test(item?.type || '') && callIdOf(item));

    const answered = transaction(() => {
      if (selectExchangeId.get(row.span_id)) return [];
      const sessionId = ensureSession(row, startedMs);
      const turnId = resolveTurn(sessionId, row, request, startedMs);
      const responseSha = putPayload(response);
      insertExchange.run(row.span_id, turnId, sessionId, row.provider ?? 'unknown', request?.model ?? null, startedMs, completedMs,
        row.response?.status ?? null, putPayload(envelope), responseSha, asJson(row.metrics), row.route ?? null, row.method ?? null,
        request?.tools === undefined ? null : putPayload(request.tools), inputKey,
        asJson({ trace_id: row.trace_id ?? null, parent_span_id: row.parent_span_id ?? null, ...(redactions ? { redactions } : {}),
          ...(cancelled ? { cancelled: true } : {}),
          request: { headers: row.request?.headers ?? null, bytes: row.request?.bytes ?? null, sha256: row.request?.sha256 ?? null },
          response: { headers: row.response?.headers ?? null, bytes: row.response?.bytes ?? null, sha256: row.response?.sha256 ?? null } }));

      const answeredCalls = [];
      for (const [position, item] of items.entries()) {
        const payloadSha = putPayload(item);
        const chatResult = item?.role === 'tool' && typeof item.tool_call_id === 'string' && item.tool_call_id;
        const resultId = chatResult || item?.call_id || item?.tool_use_id;
        const kind = chatResult ? 'tool_result' : item?.type;
        insertContext.run(row.span_id, position, item?.role ?? null, kind ?? null, resultId ?? null, payloadSha, previewOf(item));
        // A tool result the agent sends back is its report of what the call
        // did -- recorded on the call as a report, never as evidence.
        const nestedResults = (item?.role === 'user' && Array.isArray(item.content))
          ? item.content.filter((part) => TOOL_RESULT_KINDS.includes(part?.type) && (part?.tool_use_id || part?.call_id))
          : [];
        if (nestedResults.length) {
          for (const part of nestedResults) {
            const nestedId = part.tool_use_id || part.call_id;
            const call = selectAnsweredCall.get(nestedId, sessionId, startedMs);
            if (call) { setReportedResult.run(putPayload(part), call.id); answeredCalls.push(call.id); }
          }
        } else if (resultId && TOOL_RESULT_KINDS.includes(kind)) {
          const call = selectAnsweredCall.get(resultId, sessionId, startedMs);
          if (call) { setReportedResult.run(payloadSha, call.id); answeredCalls.push(call.id); }
        }
      }
      for (const [item, outputIndex] of proposals) {
        insertToolCall.run(randomUUID(), row.span_id, callIdOf(item), outputIndex, item.name ?? item.function?.name ?? 'tool',
          putPayload(item.arguments ?? item.input ?? item.function?.arguments ?? null), completedMs);
      }
      if (turnId) {
        // A response that proposes nothing more is the agent's answer. This
        // closes the turn for the agent; processes it started may still run.
        // A cancelled request ends the turn as cancelled: the agent was stopped.
        const failed = Number(row.response?.status) >= 400;
        const status = cancelled ? 'cancelled' : failed ? 'failed' : proposals.length ? 'active' : 'completed';
        if (!cancelled || !hasNewerExchange.get(turnId, startedMs)) updateTurn.run(status, completedMs, status === 'completed' ? responseSha : null, turnId);
      }
      return answeredCalls;
    });
    for (const callId of answered) checkReported({ toolCallId: callId });
    indexGuarded(() => { indexExchange(row.span_id); for (const callId of answered) indexCall(callId); });
  }

  // Rebuild the capture-time row shape the dashboard and lab consume.
  const selectContextPayloads = q('SELECT payload_sha FROM agent_context_items WHERE exchange_id = ? ORDER BY position');
  const EXCHANGE_COLUMNS = `e.*, s.external_session_id, s.agent_name, s.started_at_ms AS session_started_ms, t.user_prompt_sha, t.status AS turn_status`;
  function hydrate(record) {
    const payload = { ...getPayload(record.request_sha) };
    const tools = getPayload(record.tools_sha);
    if (tools !== null) payload.tools = tools;
    if (record.input_key) payload[record.input_key] = selectContextPayloads.all(record.id).map((item) => getPayload(item.payload_sha));
    const transport = fromJson(record.transport_json) ?? {};
    return {
      event_type: 'model.exchange',
      session_id: record.external_session_id, session_started_at: toIso(record.session_started_ms),
      // The agent that ran this session (Claude Code, OpenCode, Aider...). The
      // dataset export needs it to filter by agent, which is a different
      // question from which API provider answered (#174).
      agent: record.agent_name ?? null,
      // A trace is a turn: one prompt and everything the agent did for it.
      trace_id: record.turn_id, promptTitle: record.user_prompt_sha ? getPayload(record.user_prompt_sha) : null,
      turn_status: record.turn_status ?? null,
      span_id: record.id, parent_span_id: transport.parent_span_id ?? null,
      timestamp: toIso(record.started_at_ms), completed_at: toIso(record.completed_at_ms),
      provider: record.provider, route: record.route, method: record.method,
      metrics: fromJson(record.metrics_json),
      // Secrets masked in this exchange when it was recorded, by type.
      redactions: transport.redactions ?? null,
      ...(transport.cancelled ? { cancelled: true } : {}),
      request: { headers: transport.request?.headers ?? null, bytes: transport.request?.bytes ?? null, sha256: transport.request?.sha256 ?? null, payload },
      response: { status: record.http_status, headers: transport.response?.headers ?? null, bytes: transport.response?.bytes ?? null,
        sha256: transport.response?.sha256 ?? null, payload: getPayload(record.response_sha) },
    };
  }
  const latestSession = q(`SELECT e.session_id FROM agent_exchanges e JOIN agent_sessions s ON s.id = e.session_id
    WHERE e.turn_id IS NOT NULL AND ${ROUTES} ORDER BY s.started_at_ms DESC, e.started_at_ms DESC LIMIT 1`);
  const turnExchangesQuery = (scoped) => q(`SELECT ${EXCHANGE_COLUMNS} FROM agent_exchanges e
    JOIN agent_sessions s ON s.id = e.session_id JOIN agent_turns t ON t.id = e.turn_id
    WHERE ${ROUTES} ${scoped ? 'AND e.session_id = ?' : ''} ORDER BY e.started_at_ms DESC LIMIT ?`);
  const recentAll = turnExchangesQuery(false);
  const recentBySession = turnExchangesQuery(true);
  const recentByExternalId = q(`SELECT ${EXCHANGE_COLUMNS} FROM agent_exchanges e
    JOIN agent_sessions s ON s.id = e.session_id JOIN agent_turns t ON t.id = e.turn_id
    WHERE ${ROUTES} AND s.external_session_id = ? ORDER BY e.started_at_ms DESC LIMIT ?`);
  const exchangesForTurn = q(`SELECT ${EXCHANGE_COLUMNS} FROM agent_exchanges e
    JOIN agent_sessions s ON s.id = e.session_id JOIN agent_turns t ON t.id = e.turn_id
    WHERE ${ROUTES} AND e.turn_id = COALESCE((SELECT id FROM agent_turns WHERE id = ?),
      (SELECT turn_id FROM agent_exchanges WHERE id = ?)) ORDER BY e.started_at_ms ASC, e.id ASC LIMIT ?`);
  const selectExchange = q(`SELECT ${EXCHANGE_COLUMNS} FROM agent_exchanges e
    JOIN agent_sessions s ON s.id = e.session_id LEFT JOIN agent_turns t ON t.id = e.turn_id WHERE e.id = ?`);

  // --------------------------------------------------------- runtime evidence

  const selectSandbox = q('SELECT id, project_id FROM runtime_sandboxes WHERE id = ?');
  const insertSandbox = q(`INSERT INTO runtime_sandboxes (id, external_container_id, project_id, runtime_name, started_at_ms)
    VALUES (?, ?, ?, 'gvisor', ?)`);
  const setSandboxProject = q('UPDATE runtime_sandboxes SET project_id = ? WHERE id = ? AND project_id IS NULL');
  const selectEventId = q('SELECT id FROM runtime_events WHERE stream_id = ? AND stream_sequence = ?');
  const insertEvent = q(`INSERT INTO runtime_events (id, sandbox_id, process_id, stream_id, stream_sequence, event_kind,
    observed_at_ns, received_at_ms, tid, payload_json, decoder_version) VALUES (?,?,?,?,?,?,?,?,?,?,?)`);
  const selectProcess = q('SELECT * FROM runtime_processes WHERE sandbox_id = ? AND pid = ? AND start_time_ns IS ? ORDER BY first_seen_ms DESC LIMIT 1');
  const selectLiveParent = q(`SELECT id FROM runtime_processes WHERE sandbox_id = ? AND pid = ? AND exited_at_ns IS NULL
    ORDER BY first_seen_ms DESC LIMIT 1`);
  const insertProcess = q(`INSERT INTO runtime_processes (id, sandbox_id, pid, start_time_ns, parent_process_id, observed_ppid,
    first_seen_ns, identity_basis, first_seen_ms) VALUES (?,?,?,?,?,?,?,?,?)`);
  const closeProcess = q(`UPDATE runtime_processes SET exited_at_ns = ?, exited_at_ms = ?, exit_code = ?, exit_signal = ?, evidence_lost = NULL
    WHERE id = ? AND exited_at_ns IS NULL`);
  const loseProcesses = q(`UPDATE runtime_processes SET evidence_lost = ?
    WHERE sandbox_id = ? AND exited_at_ns IS NULL AND evidence_lost IS NULL`);
  const endSandboxStmt = q(`UPDATE runtime_sandboxes SET ended_at_ms = MAX(COALESCE(started_at_ms, ?), ?) WHERE id = ? AND ended_at_ms IS NULL`);
  const selectAcceptedAttribution = q(`SELECT id FROM runtime_attributions WHERE tool_call_id = ? AND event_id = ? AND status = 'accepted'`);
  const insertAttribution = q(`INSERT INTO runtime_attributions (id, tool_call_id, event_id, method, confidence, status, basis_json,
    attributor_version, created_at_ms, score, window_start_ms, window_end_ms) VALUES (?,?,?,?,?,'accepted',?,?,?,?,?,?)`);

  /** One sandbox lifetime per container. Process identity (pid + start
   * time) keeps a restarted container's reused pids apart regardless. */
  function ensureSandbox(containerId, projectId = null) {
    const found = selectSandbox.get(containerId);
    if (found) { if (projectId && !found.project_id) setSandboxProject.run(projectId, containerId); return containerId; }
    insertSandbox.run(containerId, containerId, projectId, Date.now());
    return containerId;
  }

  /** Appends one collector event, once: the stream is the container and the
   * sequence is the collector's own event id, so a replayed event is a no-op. */
  function recordEvent({ sandboxId, processId = null, raw: input }) {
    // argv and other strings a process carried (a token on a command line)
    // are masked like any other recorded text; ids and numbers are untouched.
    const raw = input && typeof input === 'object' ? redactor.redactValue(input).value : input;
    // An activity fact is no syscall event and has no collector id: it uses its
    // engine row id as the sequence (append-only, so a grown fact is a new row
    // and the reader keeps the newest per fact_id).
    const factKind = raw?.kind === 'activity_fact';
    const streamId = factKind ? `facts:${sandboxId}` : sourceStreamId(sandboxId, raw);
    const sequence = factKind ? Number(raw?.fact_row_id) : Number(raw?.event_id);
    if (!Number.isInteger(sequence) || sequence < 0) return null;
    const existing = selectEventId.get(streamId, sequence);
    if (existing) return existing.id;
    const id = `${streamId}:${sequence}`;
    const tid = intOrNull(raw.tid);
    insertEvent.run(id, sandboxId, processId, streamId, sequence, String(raw.kind || 'unknown'), nsText(raw.timestamp_ns), Date.now(),
      tid && tid >= 1 ? tid : null, JSON.stringify(raw), DECODER_VERSION);
    return id;
  }

  function findProcess(sandboxId, pid, startNs) { return selectProcess.get(sandboxId, pid, startNs); }

  // Fill the index for captures that predate it (or a missed hook update).
  if (!readOnly) indexGuarded(() => backfillSearchIndex());

  return {
    db, journal, recordExchange,

    /** Captured exchanges that belong to a turn, newest-first bounded,
     * returned oldest-first. Scoped to the latest session unless `history`. */
    exchangeRows({ history = false, limit = history ? 2000 : 400, externalSession = null } = {}) {
      const session = history ? null : latestSession.get()?.session_id ?? null;
      const rows = externalSession ? recentByExternalId.all(externalSession, limit)
        : session ? recentBySession.all(session, limit) : recentAll.all(limit);
      return rows.map(hydrate).reverse();
    },

    /** All captured exchanges belonging to one turn (trace), ordered oldest-first. */
    turnExchanges(turnId, {limit = 2001} = {}) {
      if (!turnId) return [];
      return exchangesForTurn.all(turnId, turnId, limit).map(hydrate);
    },

    findExchange(exchangeId) {
      const record = selectExchange.get(exchangeId);
      if (!record) return undefined;
      const row = hydrate(record);
      return { payload: row.request.payload, response: row.response.payload, provider: row.provider, route: row.route, session_id: row.session_id };
    },

    captureCheckpoint(containerId, sourceId) {
      return q('SELECT cursor FROM runtime_capture_checkpoints WHERE sandbox_id=? AND source_id=?').get(containerId, sourceId)?.cursor ?? 0;
    },
    saveCaptureProgress({containerId, projectId, sourceId, cursor, coverage}) {
      transaction(() => {
        ensureSandbox(containerId, projectId);
        const previous=q('SELECT body_json FROM runtime_capture_checkpoints WHERE sandbox_id=? AND source_id=?').get(containerId,sourceId);
        const before=previous?JSON.parse(previous.body_json):{};
        coverage={...coverage,forwarded_through_ms:Math.max(before.forwarded_through_ms??0,coverage?.forwarded_through_ms??0)||null};
        for (const stream of coverage?.streams ?? []) q(`INSERT INTO runtime_capture_streams VALUES(?,?,?)
          ON CONFLICT(id) DO UPDATE SET body_json=excluded.body_json`).run(`${containerId}:${stream.collector_id}:${stream.id}`, containerId, JSON.stringify({...stream,session_id:projectId}));
        q(`INSERT INTO runtime_capture_checkpoints VALUES(?,?,?,?) ON CONFLICT(sandbox_id,source_id)
          DO UPDATE SET cursor=excluded.cursor,body_json=excluded.body_json`).run(containerId, sourceId, cursor, JSON.stringify(coverage));
      });
    },
    recordCaptureEvent({containerId, projectId, raw}) {
      return transaction(() => recordEvent({sandboxId: ensureSandbox(containerId, projectId), raw}));
    },
    captureHealth(sessionId, {since, until, now} = {}) {
      const boxes = q("SELECT id FROM runtime_sandboxes WHERE project_id=? OR id IN (SELECT sandbox_id FROM runtime_capture_streams WHERE json_extract(body_json,'$.session_id')=?)").all(sessionId,sessionId).map(r=>r.id);
      const streams=[], checkpoints=[], events=[];
      for(const box of boxes) {
        streams.push(...q('SELECT body_json FROM runtime_capture_streams WHERE sandbox_id=?').all(box).map(r=>JSON.parse(r.body_json)));
        checkpoints.push(...q('SELECT body_json,cursor FROM runtime_capture_checkpoints WHERE sandbox_id=?').all(box).map(r=>({...JSON.parse(r.body_json),cursor:r.cursor})));
        events.push(...q("SELECT payload_json FROM runtime_events WHERE sandbox_id=? AND event_kind IN ('collection_gap','collection_error','collector_disconnected')").all(box).map(r=>JSON.parse(r.payload_json)));
      }
      return captureHealth({sessionId,streams,checkpoints,events,since,until,now});
    },

    // ---- runtime evidence writers (the gVisor forwarder)

    /** A process began running a program (exec_succeeded), or tried to and
     * failed (exec_failed). Records the process once, by pid + start time,
     * and the event every time. Returns ids for attributing it. */
    recordProcessStart({ containerId, projectId = null, raw, startedMs = null }) {
      if (!containerId || !raw) return null;
      return transaction(() => {
        const sandboxId = ensureSandbox(containerId, projectId);
        const pid = intOrNull(raw.pid);
        if (pid == null || pid < 1) return { processId: null, eventId: recordEvent({ sandboxId, raw }) };
        const startNs = nsText(raw.process_start_ns);
        let process = findProcess(sandboxId, pid, startNs);
        if (!process) {
          const ppid = intOrNull(raw.ppid);
          const parent = ppid != null ? selectLiveParent.get(sandboxId, ppid) : null;
          const observed = nsText(raw.timestamp_ns) ?? startNs ?? '0';
          const id = `${sandboxId}:${pid}:${startNs ?? `event-${raw.event_id}`}`;
          insertProcess.run(id, sandboxId, pid, startNs, parent?.id ?? null, ppid != null && ppid >= 0 ? ppid : null, observed,
            startNs ? 'pid+start_time' : 'pid+first_event (start time not reported)', Number.isFinite(startedMs) ? Math.round(startedMs) : null);
          process = { id };
        }
        return { processId: process.id, eventId: recordEvent({ sandboxId, processId: process.id, raw }) };
      });
    },

    /** Ties an observed process (its exec event) to the tool call it ran
     * for. `method` is how: marker | window | text | inherited.
     * An exact marker join supersedes any earlier weak window/text match. */
    attribute({ toolCallId, eventId, method, confidence = 'corroborated', score = null, windowStartMs = null, windowEndMs = null }) {
      if (!toolCallId || !eventId || selectAcceptedAttribution.get(toolCallId, eventId)) return false;
      if (method === 'marker' || confidence === 'exact') {
        q(`UPDATE runtime_attributions SET status = 'rejected'
          WHERE tool_call_id = ? AND status = 'accepted' AND method NOT IN ('inherited', 'marker') AND confidence != 'exact'`).run(toolCallId);
      }
      insertAttribution.run(randomUUID(), toolCallId, eventId, method, confidence,
        JSON.stringify({ method, score, window_start_ms: windowStartMs, window_end_ms: windowEndMs }), ATTRIBUTOR_VERSION, Date.now(),
        score ?? null, windowStartMs ?? null, windowEndMs ?? null);
      // The process may have exited and the call been answered before the two
      // were tied (a transcript that arrives after its commands ran): neither
      // arrival will come again to set the check.
      checkReported({ toolCallId });
      indexGuarded(() => indexCall(toolCallId));
      return true;
    },

    /** A process exited. Found by pid + start time within its sandbox, so an
     * exit still closes its process after a proxy restart. A process with no
     * row (one that forked but never exec'd) is not recorded. */
    recordProcessExit({ containerId, projectId = null, raw, endedMs = null, exit_code = null, signal = null }) {
      if (!containerId || !raw) return false;
      const closed = transaction(() => {
        const sandboxId = ensureSandbox(containerId, projectId);
        const pid = intOrNull(raw.pid);
        const process = pid != null ? findProcess(sandboxId, pid, nsText(raw.process_start_ns)) : null;
        if (!process || process.exited_at_ns != null) return null;
        const exitSignal = Number.isInteger(signal) && signal > 0 ? signal : null;
        const exitCode = exitSignal ? null : (Number.isInteger(exit_code) && exit_code >= 0 ? exit_code : null);
        closeProcess.run(nsText(raw.timestamp_ns) ?? process.first_seen_ns, Number.isFinite(endedMs) ? Math.round(endedMs) : null,
          exitCode, exitSignal, process.id);
        recordEvent({ sandboxId, processId: process.id, raw });
        return process.id;
      });
      if (!closed) return false;
      checkReported({ processId: closed });
      indexGuarded(() => indexProcessCalls(closed));
      return true;
    },

    /** The evidence that would close a sandbox's open processes can no
     * longer arrive. Marks them (never as failed) and records why. */
    loseOpenProcesses({ containerId, reason, raw = null, ended = false }) {
      if (!containerId) return 0;
      const changes = transaction(() => {
        const sandboxId = ensureSandbox(containerId);
        if (raw) recordEvent({ sandboxId, raw });
        const lost = Number(loseProcesses.run(String(reason || 'unknown'), sandboxId).changes);
        if (ended) endSandboxStmt.run(Date.now(), Date.now(), sandboxId);
        return lost;
      });
      if (changes) indexGuarded(() => {
        const rows = q(`SELECT DISTINCT a.tool_call_id FROM runtime_attributions a
          JOIN runtime_events ev ON ev.id = a.event_id JOIN runtime_processes p ON p.id = ev.process_id
          WHERE p.sandbox_id = ? AND p.evidence_lost IS NOT NULL`).all(containerId);
        for (const row of rows) indexCall(row.tool_call_id);
      });
      return changes;
    },

    /** The session's proposed calls that no process has been tied to yet,
     * each with its causal window: from the request that proposed it to the
     * first later request in the session that carried its result back (or the
     * recorded transcript tool-result timestamp, null while none has). */
    candidatesInWindow(startMs, endMs, { sessionId = null } = {}) {
      if (!sessionId) return [];
      const rows = q(`SELECT c.id, c.external_call_id, c.tool_name, c.arguments_sha, e.started_at_ms,
          COALESCE(
            (SELECT MIN(r.started_at_ms) FROM agent_context_items ci JOIN agent_exchanges r ON r.id = ci.exchange_id
              WHERE ci.external_call_id = c.external_call_id AND ci.kind IN (${marks(TOOL_RESULT_KINDS)})
                AND r.session_id = e.session_id AND r.started_at_ms >= e.started_at_ms AND r.id != e.id),
            (SELECT CAST(json_extract(rp.content, '$.recorded_at_ms') AS INTEGER) FROM agent_payloads rp
              WHERE rp.sha = c.reported_result_sha AND json_extract(rp.content, '$.recorded_at_ms') IS NOT NULL)
          ) AS window_end
        FROM agent_tool_calls c
        JOIN agent_exchanges e ON e.id = c.exchange_id
        JOIN agent_sessions s ON s.id = e.session_id
        WHERE e.started_at_ms BETWEEN ? AND ? AND s.external_session_id = ?
          AND NOT EXISTS (SELECT 1 FROM runtime_attributions a
            WHERE a.tool_call_id = c.id AND a.status = 'accepted' AND a.method != 'inherited')
        ORDER BY e.started_at_ms, c.output_index`).all(...TOOL_RESULT_KINDS, startMs, endMs, sessionId);
      return rows.map((row) => ({ call_id: row.id, external_call_id: row.external_call_id, tool_name: row.tool_name, timestamp: row.started_at_ms,
        args: getPayload(row.arguments_sha), window_start: row.started_at_ms, window_end: row.window_end ?? null }));
    },

    /** Calls in this session eligible for an exact RAYTRACE_CALL_ID marker join:
     * any call that does not yet have an accepted exact/marker attribution,
     * including calls currently holding only a weak window/text attribution. */
    markerCandidates({ sessionId = null, externalCallIds = null, sinceMs = null } = {}) {
      if (!sessionId) return [];
      const list = Array.isArray(externalCallIds) ? [...new Set(externalCallIds.filter((id) => typeof id === 'string' && id))] : null;
      if (list && !list.length) return [];
      let sql = `SELECT c.id, c.external_call_id, c.tool_name, e.started_at_ms
        FROM agent_tool_calls c
        JOIN agent_exchanges e ON e.id = c.exchange_id
        JOIN agent_sessions s ON s.id = e.session_id
        WHERE s.external_session_id = ?
          AND NOT EXISTS (SELECT 1 FROM runtime_attributions a
            WHERE a.tool_call_id = c.id AND a.status = 'accepted' AND (a.method = 'marker' OR a.confidence = 'exact'))`;
      const params = [sessionId];
      if (list) {
        sql += ` AND c.external_call_id IN (${marks(list)})`;
        params.push(...list);
      }
      if (Number.isFinite(sinceMs)) {
        sql += ' AND e.started_at_ms >= ?';
        params.push(Math.round(sinceMs));
      }
      sql += ' ORDER BY e.started_at_ms, c.output_index';
      return q(sql).all(...params).map((row) => ({
        call_id: row.id, external_call_id: row.external_call_id, tool_name: row.tool_name,
        timestamp: row.started_at_ms, window_start: row.started_at_ms, window_end: null,
      }));
    },

    /** A session's sandbox processes that no call accounts for, first seen at
     * or after `sinceMs`, oldest first, each with its first exec event, its
     * parent process, and the call that parent is tied to (null when none). */
    unattributedProcesses({ sessionId, sinceMs }) {
      if (!sessionId) return [];
      const accepted = (process) => `SELECT a.tool_call_id FROM runtime_attributions a JOIN runtime_events e ON e.id = a.event_id
        WHERE e.process_id = ${process} AND a.status = 'accepted' LIMIT 1`;
      return q(`SELECT p.id AS process_id, p.parent_process_id, p.first_seen_ms, ev.id AS event_id, ev.payload_json,
          (${accepted('p.parent_process_id')}) AS parent_call_id
        FROM runtime_processes p
        JOIN runtime_sandboxes s ON s.id = p.sandbox_id
        JOIN runtime_events ev ON ev.id = (SELECT e.id FROM runtime_events e
          WHERE e.process_id = p.id AND e.event_kind = 'exec_succeeded' ORDER BY e.stream_sequence LIMIT 1)
        WHERE s.project_id = ? AND p.first_seen_ms >= ? AND NOT EXISTS (${accepted('p.id')})
        ORDER BY p.first_seen_ms, ev.stream_sequence`).all(sessionId, Math.round(sinceMs))
        .map((row) => ({ process_id: row.process_id, parent_process_id: row.parent_process_id ?? null, event_id: row.event_id, first_seen_ms: row.first_seen_ms,
          parent_call_id: row.parent_call_id ?? null, raw: fromJson(row.payload_json) ?? {} }));
    },

    /** Changes whenever anything the trace list shows could have: a cheap
     * key for caching it. Counts only ever grow; a result reported back or a
     * process exiting changes a count too. */
    dataVersion() {
      return Object.values(q(`SELECT (SELECT count(*) FROM agent_exchanges) AS exchanges,
          (SELECT count(*) FROM agent_tool_calls WHERE reported_result_sha IS NOT NULL) AS results,
          (SELECT count(*) FROM runtime_events) AS events, (SELECT count(*) FROM runtime_attributions) AS attributions,
          (SELECT count(*) FROM workspace_snapshots) AS snapshots,
          (SELECT COALESCE(MAX(json_extract(body_json,'$.checked_at_ms')),0) FROM runtime_capture_checkpoints) AS health`).get()).join(':');
    },

    // ---- workspace snapshots (a sandboxed Claude Code's hook)

    /** Where the project folder stood after a call or at a prompt. The same
     * snapshot sent twice (a resend after 409) is recorded once. */
    recordSnapshot({ sessionId, agentSessionId = null, snapshot }) {
      const id = createHash('sha256').update([sessionId, agentSessionId, snapshot.taken_on, snapshot.call_id, snapshot.commit, snapshot.taken_at].join('\0')).digest('hex');
      q(`INSERT OR IGNORE INTO workspace_snapshots (id, session_id, agent_session_id, taken_on, call_id, commit_sha, parent_sha, changed, taken_at_ms, changes_json)
        VALUES (?,?,?,?,?,?,?,?,?,?)`).run(id, sessionId, agentSessionId, snapshot.taken_on, snapshot.call_id ?? null, snapshot.commit,
        snapshot.parent ?? null, snapshot.changed ? 1 : 0, Math.round(toMs(snapshot.taken_at) ?? Date.now()),
        JSON.stringify({ changes: snapshot.changes ?? [], too_big: snapshot.too_big ?? [] }));
      return id;
    },

    /** Every snapshot of one agent session filed under `sessionId`, oldest first. */
    snapshotsForAgentSession({ sessionId, agentSessionId }) {
      return q(`SELECT taken_on, call_id, commit_sha, parent_sha, changed, taken_at_ms FROM workspace_snapshots
        WHERE session_id = ? AND agent_session_id = ? ORDER BY taken_at_ms`).all(sessionId, agentSessionId)
        .map((row) => ({ taken_on: row.taken_on, call_id: row.call_id, commit: row.commit_sha, parent: row.parent_sha ?? null,
          changed: row.changed === 1, taken_at_ms: row.taken_at_ms }));
    },

    /** The snapshot taken after each of these calls (external call ids), by call id. */
    snapshotsForCalls(callIds, { sessionId } = {}) {
      const list = [...new Set((callIds ?? []).filter(Boolean))];
      if (!list.length) return new Map();
      let sql = `SELECT call_id, commit_sha, parent_sha, changed, taken_at_ms, changes_json FROM workspace_snapshots
        WHERE call_id IN (${marks(list)})`;
      const params = [...list];
      if (sessionId) {
        sql += ' AND (session_id = ? OR agent_session_id = ?)';
        params.push(sessionId, sessionId);
      }
      sql += ' ORDER BY taken_at_ms';
      const rows = q(sql).all(...params);
      return new Map(rows.map((row) => {
        const body = fromJson(row.changes_json) ?? {};
        return [row.call_id, { commit: row.commit_sha, parent: row.parent_sha, changed: row.changed === 1, taken_at: toIso(row.taken_at_ms),
          changes: body.changes ?? [], too_big: body.too_big ?? [] }];
      }));
    },

    /** File operations the kernel recorded under these external call ids
     * (`file_operation_targets`, through an accepted attribution). Empty for a
     * store that never captured syscall-level file context. */
    fileTargetsForCalls(externalCallIds, { sessionId = null } = {}) {
      const list = [...new Set((externalCallIds ?? []).filter((id) => typeof id === 'string' && id))];
      if (!list.length) return new Map();
      let sql = `SELECT c.external_call_id AS call_id, t.id, t.target_role, t.supplied_path, t.observed_path,
          t.base_path, t.resolution_status, sc.syscall_name, sc.outcome
        FROM agent_tool_calls c
        JOIN agent_exchanges e ON e.id = c.exchange_id
        JOIN agent_sessions s ON s.id = e.session_id
        JOIN runtime_attributions a ON a.tool_call_id = c.id AND a.status = 'accepted'
        JOIN runtime_events ev ON ev.id = a.event_id
        JOIN runtime_syscall_calls sc ON sc.process_id = ev.process_id AND sc.sandbox_id = ev.sandbox_id
        JOIN file_operation_targets t ON t.syscall_call_id = sc.id AND t.sandbox_id = sc.sandbox_id
        WHERE c.external_call_id IN (${marks(list)})`;
      const params = [...list];
      if (sessionId) {
        sql += ' AND (s.external_session_id = ? OR s.id = ?)';
        params.push(sessionId, sessionId);
      }
      sql += ' ORDER BY sc.id, t.id';
      const byCall = new Map();
      for (const row of q(sql).all(...params)) {
        if (!byCall.has(row.call_id)) byCall.set(row.call_id, []);
        byCall.get(row.call_id).push({
          id: row.id,
          target_role: row.target_role,
          supplied_path: row.supplied_path ?? null,
          observed_path: row.observed_path ?? null,
          base_path: row.base_path ?? null,
          resolution_status: row.resolution_status,
          syscall_name: row.syscall_name ?? null,
          outcome: row.outcome ?? null,
        });
      }
      return byCall;
    },

    // ---- readers (the dashboard)

    /** Proposed vs observed for every call in these exchanges: the call, and
     * the process it ran as (its accepted, non-inherited attribution). */
    divergence(exchangeIds) {
      if (!exchangeIds.length) return [];
      return q(`SELECT c.external_call_id AS call_id, c.exchange_id AS span_id, c.output_index, c.tool_name AS name,
          a.method, a.confidence, a.score, a.window_start_ms, a.window_end_ms, a.reported_check, a.event_id,
          json_extract(ev.payload_json, '$.argv') AS attributed_argv_json,
          p.id AS process_id, p.pid, p.start_time_ns, p.first_seen_ms, p.exited_at_ms, p.exited_at_ns, p.exit_code, p.exit_signal, p.evidence_lost,
          ${PROCESS_FACTS},
          (SELECT COUNT(*) FROM runtime_attributions d WHERE d.tool_call_id = c.id AND d.status = 'accepted' AND d.method = 'inherited') AS descendant_count
        FROM agent_tool_calls c
        LEFT JOIN runtime_attributions a ON a.id = (SELECT a2.id FROM runtime_attributions a2
          WHERE a2.tool_call_id = c.id AND a2.status = 'accepted' AND a2.method != 'inherited'
          ORDER BY CASE WHEN a2.confidence = 'exact' OR a2.method = 'marker' THEN 0 ELSE 1 END, a2.created_at_ms DESC LIMIT 1)
        LEFT JOIN runtime_events ev ON ev.id = a.event_id
        LEFT JOIN runtime_processes p ON p.id = ev.process_id
        WHERE c.exchange_id IN (${marks(exchangeIds)}) ORDER BY c.exchange_id, c.output_index`).all(...exchangeIds)
        .map((row) => {
          const { status, error } = processOutcome(row);
          return {
            call_id: row.call_id, span_id: row.span_id, output_index: row.output_index, name: row.name,
            outcome: row.event_id ? 'as_proposed' : 'not_executed',
            status, error, source: row.event_id ? 'gvisor' : null,
            match_score: row.score, match_basis: row.method === 'marker' ? 'id' : row.method ?? null,
            kernel_confirmed: row.event_id ? 1 : 0, kernel_match_score: row.score,
            tier: row.confidence ? TIER[row.confidence] : null,
            pid: row.pid ?? null, exit_code: row.exit_code ?? null, reported_check: row.reported_check ?? null,
            exec_id: row.event_id ?? null, start_time_ns: row.start_time_ns ?? null,
            // The command that was matched to the call. A process can exec
            // more than once (Codex's environment setup, then the command it
            // was asked to run), and the matched exec is the one to show.
            started_at: toIso(row.first_seen_ms), ended_at: toIso(row.exited_at_ms), argv: fromJson(row.attributed_argv_json ?? row.argv_json),
            window_start_ms: row.window_start_ms ?? null, window_end_ms: row.window_end_ms ?? null,
            descendant_count: row.descendant_count ?? 0,
          };
        });
    },

    /** Processes that ran underneath each call in these exchanges (inherited
     * attributions), in the order they started. */
    descendants(exchangeIds) {
      if (!exchangeIds.length) return [];
      return q(`SELECT c.external_call_id AS parent_call_id, ev.id AS event_id, a.confidence,
          json_extract(ev.payload_json, '$.argv') AS attributed_argv_json,
          p.id AS process_id, p.pid, p.observed_ppid, p.start_time_ns, p.first_seen_ms, p.exited_at_ms, p.exited_at_ns,
          p.exit_code, p.exit_signal, p.evidence_lost, ${PROCESS_FACTS}
        FROM runtime_attributions a
        JOIN agent_tool_calls c ON c.id = a.tool_call_id
        JOIN runtime_events ev ON ev.id = a.event_id
        JOIN runtime_processes p ON p.id = ev.process_id
        WHERE a.status = 'accepted' AND a.method = 'inherited' AND c.exchange_id IN (${marks(exchangeIds)})
        ORDER BY c.external_call_id, p.first_seen_ms, p.pid`).all(...exchangeIds)
        .map((row) => ({ parent_call_id: row.parent_call_id, id: row.event_id, tier: TIER[row.confidence] ?? 'corroborated',
          pid: row.pid, ppid: row.observed_ppid, start_time_ns: row.start_time_ns, argv: fromJson(row.attributed_argv_json ?? row.argv_json) ?? [],
          ...processOutcome(row), started_at: toIso(row.first_seen_ms), ended_at: toIso(row.exited_at_ms) }));
    },

    /** Which call each of a sandbox's processes belongs to, for annotating
     * its process tree. A process with no accepted attribution comes back
     * with both call ids null: it ran, and nothing accounts for it. */
    attributionsForProcesses({ containerId, pids }) {
      const list = [...new Set((pids ?? []).filter(Number.isInteger))];
      if (!containerId || !list.length) return [];
      return q(`SELECT p.pid, p.start_time_ns,
          (SELECT c.external_call_id FROM runtime_attributions a JOIN runtime_events ev ON ev.id = a.event_id
            JOIN agent_tool_calls c ON c.id = a.tool_call_id
            WHERE ev.process_id = p.id AND a.status = 'accepted' AND a.method != 'inherited' LIMIT 1) AS call_id,
          (SELECT c.external_call_id FROM runtime_attributions a JOIN runtime_events ev ON ev.id = a.event_id
            JOIN agent_tool_calls c ON c.id = a.tool_call_id
            WHERE ev.process_id = p.id AND a.status = 'accepted' AND a.method = 'inherited' LIMIT 1) AS parent_call_id,
          (SELECT a.confidence FROM runtime_attributions a JOIN runtime_events ev ON ev.id = a.event_id
            WHERE ev.process_id = p.id AND a.status = 'accepted' LIMIT 1) AS confidence,
          (SELECT a.method FROM runtime_attributions a JOIN runtime_events ev ON ev.id = a.event_id
            WHERE ev.process_id = p.id AND a.status = 'accepted' AND a.method != 'inherited' LIMIT 1) AS method
        FROM runtime_processes p WHERE p.sandbox_id = ? AND p.pid IN (${marks(list)})`).all(containerId, ...list)
        .map((row) => ({ pid: row.pid, start_time_ns: row.start_time_ns, call_id: row.call_id ?? null, parent_call_id: row.parent_call_id ?? null,
          tier: row.confidence ? TIER[row.confidence] : 'unverified', match_basis: row.method === 'marker' ? 'id' : row.method ?? null }));
    },

    // ---- auxiliary features

    recordProxyError(row) {
      const route = row.route != null ? redactor.redact(sanitizeRoute(row.route)).text : null;
      const error = row.error != null ? redactor.redact(String(row.error)).text : null;
      const cause = row.cause !== undefined ? redactor.redactValue(row.cause).value : undefined;
      const causeJson = asJson(cause);
      const occurredAtMs = toMs(row.timestamp);
      const inserted = q('INSERT INTO proxy_errors (trace_id, occurred_at_ms, provider, route, error, cause_json) VALUES (?,?,?,?,?,?)')
        .run(row.trace_id ?? null, occurredAtMs, row.provider ?? null, route, error, causeJson);
      indexGuarded(() => indexProxyErrorRow({ rowid: Number(inserted.lastInsertRowid), occurred_at_ms: occurredAtMs,
        provider: row.provider ?? null, route, error, cause_json: causeJson }));
    },
    saveExperiment(job) {
      q(`INSERT OR REPLACE INTO lab_experiments (id, exchange_id, created_at_ms, status, kind, model, body_json) VALUES (?,?,?,?,?,?,?)`)
        .run(job.id, job.exchange_id ?? null, toMs(job.created_at) ?? Date.now(), job.status ?? null, job.kind ?? 'experiment', job.model ?? null, JSON.stringify(job));
    },
    loadExperiments(limit = 200) {
      return q('SELECT body_json FROM lab_experiments ORDER BY created_at_ms DESC LIMIT ?').all(limit)
        .map((record) => fromJson(record.body_json)).filter(Boolean);
    },
    getExplanation(key) { return fromJson(q('SELECT body_json FROM step_explanations WHERE key = ?').get(key)?.body_json ?? null); },
    putExplanation(key, value) { q('INSERT OR REPLACE INTO step_explanations (key, created_at_ms, body_json) VALUES (?,?,?)').run(key, Date.now(), JSON.stringify(value)); },
    getSummary(key) { return fromJson(q('SELECT body_json FROM exchange_summaries WHERE key = ?').get(key)?.body_json ?? null); },
    putSummary(key, exchangeId, value) {
      q('INSERT OR REPLACE INTO exchange_summaries (key, exchange_id, created_at_ms, body_json) VALUES (?,?,?,?)').run(key, exchangeId ?? null, Date.now(), JSON.stringify(value));
    },
    summaryForSpan(exchangeId) {
      return fromJson(q('SELECT body_json FROM exchange_summaries WHERE exchange_id = ? ORDER BY created_at_ms DESC LIMIT 1').get(exchangeId)?.body_json ?? null);
    },
    /** Model-written sentence for a sandbox command no rule could describe,
     * keyed by the command so the same command is never paid for twice. */
    getCommandDescription(command) {
      return q('SELECT description FROM command_descriptions WHERE key = ?').get(sha256(String(command)))?.description ?? null;
    },
    putCommandDescription(command, description, model = null) {
      q('INSERT OR REPLACE INTO command_descriptions (key, command, description, model, created_at_ms) VALUES (?,?,?,?,?)')
        .run(sha256(String(command)), String(command), String(description), model, Date.now());
    },
    /** What each tool call asked for and what the agent was told back, keyed
     * by the external call id the attribution rows carry. The raw material for
     * a Jev assessment; call-assessment.mjs decides how much of it to send. */
    toolCallContexts(externalCallIds) {
      const list = [...new Set((externalCallIds ?? []).filter((id) => typeof id === 'string' && id))];
      if (!list.length) return new Map();
      const rows = q(`SELECT c.external_call_id, c.tool_name, c.arguments_sha, c.reported_result_sha
        FROM agent_tool_calls c JOIN agent_exchanges e ON e.id = c.exchange_id
        WHERE c.external_call_id IN (${marks(list)}) ORDER BY e.started_at_ms`).all(...list);
      // Later rows win: a replayed call keeps the newest arguments and result.
      return new Map(rows.map((row) => [row.external_call_id, {
        tool_name: row.tool_name, args: getPayload(row.arguments_sha), result: getPayload(row.reported_result_sha) }]));
    },
    toolCallResult(externalCallId, { exchangeId, sessionId } = {}) {
      if (!externalCallId) return null;
      let sql = `SELECT c.reported_result_sha
        FROM agent_tool_calls c JOIN agent_exchanges e ON e.id = c.exchange_id
        WHERE c.external_call_id = ? AND c.reported_result_sha IS NOT NULL`;
      const params = [externalCallId];
      if (exchangeId) {
        sql += ' AND c.exchange_id = ?';
        params.push(exchangeId);
      } else if (sessionId) {
        sql += ' AND (e.session_id = ? OR e.session_id IN (SELECT id FROM agent_sessions WHERE external_session_id = ?))';
        params.push(sessionId, sessionId);
      }
      sql += ' ORDER BY e.started_at_ms DESC LIMIT 1';
      const row = q(sql).get(...params);
      return row ? getPayload(row.reported_result_sha) : null;
    },
    recordToolResult(externalCallId, resultItem, { exchangeId, sessionId } = {}) {
      if (!externalCallId || !resultItem || (!exchangeId && !sessionId)) return null;
      let sql = `SELECT c.id FROM agent_tool_calls c
        JOIN agent_exchanges e ON e.id = c.exchange_id
        WHERE c.external_call_id = ? AND c.reported_result_sha IS NULL`;
      const params = [externalCallId];
      if (exchangeId) {
        sql += ' AND c.exchange_id = ?';
        params.push(exchangeId);
      } else {
        sql += ' AND (e.session_id = ? OR e.session_id IN (SELECT id FROM agent_sessions WHERE external_session_id = ?))';
        params.push(sessionId, sessionId);
      }
      sql += ' ORDER BY e.started_at_ms DESC LIMIT 1';
      const call = q(sql).get(...params);
      if (!call) return null;
      const payloadSha = putPayload(redactor.redactValue(resultItem).value);
      setReportedResult.run(payloadSha, call.id);
      checkReported({ toolCallId: call.id });
      indexGuarded(() => indexCall(call.id));
      return call.id;
    },
    getCallAssessment(key) { return fromJson(q('SELECT body_json FROM call_assessments WHERE key = ?').get(key)?.body_json ?? null); },
    putCallAssessment(key, callId, model, value) {
      q('INSERT OR REPLACE INTO call_assessments (key, call_id, model, created_at_ms, body_json) VALUES (?,?,?,?,?)')
        .run(key, callId ?? null, model ?? null, Date.now(), JSON.stringify(value));
    },

    /** Splunk-style search over the derived index (proxy/search.mjs). */
    search(options) { return runSearch(db, options); },
    failureSignatures(options) { return topFailureSignatures(db, options); },
    /** Rebuild the derived search index from the evidence tables. */
    reindexSearch() {
      return transaction(() => {
        db.exec('DELETE FROM search_events');
        for (const call of q('SELECT id FROM agent_tool_calls').all()) indexCall(call.id);
        for (const turn of q('SELECT id FROM agent_turns').all()) indexTurn(turn.id);
        for (const row of q('SELECT rowid, * FROM proxy_errors').all()) indexProxyErrorRow(row);
        return q('SELECT COUNT(*) AS n FROM search_events').get().n;
      });
    },

    stats() {
      const one = (sql) => db.prepare(sql).get();
      return {
        sessions: one('SELECT COUNT(*) AS n FROM agent_sessions').n,
        turns: one('SELECT COUNT(*) AS n FROM agent_turns').n,
        exchanges: one('SELECT COUNT(*) AS n FROM agent_exchanges').n,
        payloads: one('SELECT COUNT(*) AS n, COALESCE(SUM(length(content)),0) AS bytes FROM agent_payloads'),
        processes: one('SELECT COUNT(*) AS n FROM runtime_processes').n,
      };
    },

    /** Deletes these sessions (agent_sessions.external_session_id: a local
     * sandbox's rtp- id, or a Claude Code session id) and all that hangs off
     * them -- turns, exchanges, tool calls, the sandbox's recorded processes
     * and events, snapshots and search rows -- then any payload nothing
     * refers to any more (payloads are shared by content, so one another
     * session uses stays). Returns how many sessions went. Used when a local
     * sandbox is destroyed with its logs. */
    forgetSessions(sessionIds) {
      if (!sessionIds.length) return 0;
      // A sandbox's Playground forks (lab_experiments, kind fork) go with it,
      // and so do their own sessions, which are filed under the fork's id.
      const parents = sessionIds.map(() => '?').join(',');
      const forks = q(`SELECT id FROM lab_experiments WHERE kind = 'fork' AND json_extract(body_json, '$.parent') IN (${parents})`)
        .all(...sessionIds).map((row) => row.id);
      const externalIds = [...sessionIds, ...forks];
      const marks = externalIds.map(() => '?').join(',');
      // Runtime events, syscalls and their classifications are append-only
      // (schema/runtime_evidence.sql, classification.sql):
      // nothing may change recorded evidence. Their owner deleting a whole
      // sandbox is the one exception, so those guards are lifted for these
      // deletes and put back as they were, in the same transaction: if any of
      // it fails, nothing changed and the guards were never off.
      const guards = q(`SELECT sql FROM sqlite_schema WHERE type = 'trigger'
        AND name IN ('runtime_events_no_delete', 'runtime_syscall_calls_no_delete', 'classification_results_no_delete')`).all().map((row) => row.sql);
      return transaction(() => {
        db.exec('DROP TRIGGER IF EXISTS runtime_events_no_delete; DROP TRIGGER IF EXISTS runtime_syscall_calls_no_delete; DROP TRIGGER IF EXISTS classification_results_no_delete;');
        const sessions = `SELECT id FROM agent_sessions WHERE external_session_id IN (${marks})`;
        const exchanges = `SELECT id FROM agent_exchanges WHERE session_id IN (${sessions})`;
        const calls = `SELECT id FROM agent_tool_calls WHERE exchange_id IN (${exchanges})`;
        const boxes = `SELECT id FROM runtime_sandboxes WHERE project_id IN (${marks})`;
        for (const sql of [
          `DELETE FROM external_access WHERE sandbox_id IN (${marks})`,
          `DELETE FROM search_events WHERE session_external IN (${marks}) OR session_id IN (${sessions})`,
          `DELETE FROM workspace_snapshots WHERE session_id IN (${marks})`,
          `DELETE FROM runtime_attributions WHERE tool_call_id IN (${calls})
             OR event_id IN (SELECT id FROM runtime_events WHERE sandbox_id IN (${boxes}))`,
          `DELETE FROM classification_results WHERE syscall_call_id IN (SELECT id FROM runtime_syscall_calls WHERE sandbox_id IN (${boxes}))`,
          `DELETE FROM file_label_assignments WHERE target_id IN (SELECT id FROM file_operation_targets WHERE sandbox_id IN (${boxes}))`,
          `DELETE FROM file_operation_targets WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM file_objects WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM runtime_syscall_calls WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM runtime_events WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM runtime_processes WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM runtime_capture_streams WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM runtime_capture_checkpoints WHERE sandbox_id IN (${boxes})`,
          `DELETE FROM runtime_sandboxes WHERE project_id IN (${marks})`,
          `DELETE FROM call_assessments WHERE call_id IN (
             SELECT external_call_id FROM agent_tool_calls WHERE exchange_id IN (${exchanges}) AND external_call_id IS NOT NULL
           ) AND call_id NOT IN (
             SELECT external_call_id FROM agent_tool_calls WHERE exchange_id NOT IN (${exchanges}) AND external_call_id IS NOT NULL
           )`,
          `DELETE FROM agent_context_items WHERE exchange_id IN (${exchanges})`,
          `DELETE FROM eval_labels WHERE exchange_id IN (${exchanges})`,
          `DELETE FROM agent_tool_calls WHERE exchange_id IN (${exchanges})`,
          `DELETE FROM exchange_summaries WHERE exchange_id IN (${exchanges})`,
          `DELETE FROM lab_experiments WHERE exchange_id IN (${exchanges}) OR id IN (${marks})`,
          `DELETE FROM agent_exchanges WHERE session_id IN (${sessions})`,
          `DELETE FROM human_labels WHERE trace_id IN (SELECT id FROM agent_turns WHERE session_id IN (${sessions}))`,
          `DELETE FROM agent_turns WHERE session_id IN (${sessions})`,
        ]) {
          const uses = (sql.match(/\?/g) || []).length / externalIds.length;
          q(sql).run(...Array.from({ length: uses }, () => externalIds).flat());
        }
        const gone = q(`DELETE FROM agent_sessions WHERE external_session_id IN (${marks})`).run(...externalIds).changes;
        db.exec(`DELETE FROM agent_payloads WHERE sha NOT IN (
          SELECT user_prompt_sha FROM agent_turns WHERE user_prompt_sha IS NOT NULL
          UNION SELECT final_response_sha FROM agent_turns WHERE final_response_sha IS NOT NULL
          UNION SELECT request_sha FROM agent_exchanges WHERE request_sha IS NOT NULL
          UNION SELECT response_sha FROM agent_exchanges WHERE response_sha IS NOT NULL
          UNION SELECT tools_sha FROM agent_exchanges WHERE tools_sha IS NOT NULL
          UNION SELECT arguments_sha FROM agent_tool_calls WHERE arguments_sha IS NOT NULL
          UNION SELECT reported_result_sha FROM agent_tool_calls WHERE reported_result_sha IS NOT NULL
          UNION SELECT payload_sha FROM agent_context_items)`);
        for (const sql of guards) db.exec(sql);
        return gone;
      });
    },

    /** Total number of recorded prompt turns across all agents. */
    /**
     * Sandboxes grouped by project, with the one fact recovery needs (#381):
     * whether the project's agent can still write.
     *
     * A transcript copy is filed under the sandbox's `rtp-` id, but the session
     * those exchanges belong to is keyed by the sandbox's `project_id`
     * (`filedUnder` is the sandbox id for the *directory*, while
     * `recordSnapshot`/`ingestClaudeCode` file the session under the id the
     * caller passes). Recovering by container id alone therefore looked up the
     * wrong session and found nothing to finalize.
     *
     * A sandbox can also be restarted, and a restart inserts a *new* container
     * row with the same `project_id`. Treating one ended row as proof would
     * finalize a transcript the restarted container is still writing, which is
     * the truncated-call failure this whole change exists to avoid — so a
     * project counts as stopped only when every one of its rows has ended.
     */
    sandboxProjects() {
      return q(`SELECT project_id AS projectId,
          MIN(ended_at_ms) AS firstEndedAtMs,
          COUNT(*) AS containers,
          SUM(CASE WHEN ended_at_ms IS NULL THEN 1 ELSE 0 END) AS running
        FROM runtime_sandboxes
        WHERE project_id IS NOT NULL
        GROUP BY project_id`).all();
    },

    /**
     * The `span_id`s already recorded for a session (#381).
     *
     * Comparing against a count of exchanges was wrong: a session holds calls
     * the proxy captured straight from the wire as well as ones filed from a
     * transcript copy, so `exchanges > transcript calls` let a stranded call
     * look already-recorded and skip it silently. The transcript's own call ids
     * are what a recovery pass has to difference against, so it asks for those.
     */
    recordedSpanIdsForSession(externalSessionId) {
      if (!externalSessionId) return new Set();
      return new Set(q(`SELECT e.id FROM agent_exchanges e
        JOIN agent_sessions s ON s.id = e.session_id
        WHERE s.external_session_id = ?`).all(externalSessionId).map((row) => row.id));
    },

    /**
     * Sessions with a turn that never finished (#381).
     *
     * A recovery pass needs to know which transcripts to open, and reading every
     * `.jsonl` under a user's projects directory to find them is what made the
     * first version expensive: heavy users have thousands of files and hundreds
     * of MB, parsed in full on the event loop at every proxy start.
     *
     * A turn is unfinished exactly while its status is `active`, which is the
     * status a response that proposed more work leaves behind — the agent was
     * going to run that call and come back. `ended_at_ms` is not the signal: every
     * `recordExchange` stamps it, so an active turn carries one too. Status is.
     *
     * `transcripts` is the same `{ path, sessionId }` shape `transcriptsToFinalize`
     * takes; a session with no copy on disk is left out.
     */
    sessionsWithUnfinishedTurns() {
      return q(`SELECT s.external_session_id AS sessionId,
          COUNT(DISTINCT t.id) AS unfinishedTurns
        FROM agent_turns t JOIN agent_sessions s ON s.id = t.session_id
        WHERE t.status = 'active'
        GROUP BY s.external_session_id`).all();
    },
    turnCount() {
      return Number(q('SELECT COUNT(*) AS n FROM agent_turns').get()?.n ?? 0);
    },

    /** Records an external-service relay call made from a sandbox. */
    recordExternalAccess({ sandbox_id, service, action, target, allowed, status, detail = null, timestamp = null } = {}) {
      if (!sandbox_id || !service || !action) return null;
      const ms = timestamp ? Date.parse(timestamp) : Date.now();
      const createdAtMs = Number.isFinite(ms) ? ms : Date.now();
      const id = randomUUID();
      q(`INSERT INTO external_access (id, sandbox_id, service, action, target, allowed, status, detail, created_at_ms)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(id, sandbox_id, service, action, String(target ?? ''), allowed ? 1 : 0, Number(status) || 0, detail ? String(detail) : null, createdAtMs);
      return id;
    },

    /** Lists recorded external-service calls for one sandbox, newest first. */
    externalAccessForSandbox(sandboxId, limit = 200) {
      if (!sandboxId) return [];
      return q(`SELECT id, sandbox_id, service, action, target, allowed, status, detail, created_at_ms
        FROM external_access WHERE sandbox_id = ? ORDER BY created_at_ms DESC LIMIT ?`).all(sandboxId, limit)
        .map((r) => ({ ...r, allowed: Boolean(r.allowed), timestamp: new Date(r.created_at_ms).toISOString() }));
    },


    /** Records what a person decided about one trace (the export's
     * `human_labels`). One row per trace: labelling it again replaces the
     * previous answer. A `first_bad_step` that is not a call of this trace is
     * refused rather than stored, so the export cannot point at a call that
     * does not exist. */
    recordHumanLabel(traceId, { correct = null, firstBadStep = null, reason = null, at = null } = {}) {
      if (typeof traceId !== 'string' || !traceId) throw new Error('A human label needs a trace id.');
      const badStep = firstBadStep ? String(firstBadStep) : null;
      if (badStep && !q('SELECT 1 FROM agent_tool_calls c JOIN agent_exchanges e ON e.id = c.exchange_id WHERE e.turn_id = ? AND c.external_call_id = ? LIMIT 1').get(traceId, badStep)) {
        throw new Error(`Call ${badStep} is not part of trace ${traceId}.`);
      }
      const ms = at ? Date.parse(at) : Date.now();
      const atMs = Number.isFinite(ms) ? ms : Date.now();
      const safeReason = reason ? redactor.redact(String(reason)).text : null;
      q(`INSERT INTO human_labels (trace_id, correct, first_bad_step, reason, updated_at_ms) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(trace_id) DO UPDATE SET correct = excluded.correct, first_bad_step = excluded.first_bad_step,
          reason = excluded.reason, updated_at_ms = excluded.updated_at_ms`)
        .run(traceId, correct === null || correct === undefined ? null : (correct ? 1 : 0), badStep, safeReason, atMs);
      return this.humanLabelForTrace(traceId);
    },

    /** The label a person left on a trace, or null. */
    humanLabelForTrace(traceId) {
      if (!traceId) return null;
      const row = q('SELECT trace_id, correct, first_bad_step, reason, updated_at_ms FROM human_labels WHERE trace_id = ?').get(traceId);
      return row ? { traceId: row.trace_id, correct: row.correct === null ? null : Boolean(row.correct),
        firstBadStep: row.first_bad_step ?? null, reason: row.reason ?? null, updatedAt: new Date(row.updated_at_ms).toISOString() } : null;
    },

    /** Removes a person's judgement of a trace. Safe when there is none. */
    clearHumanLabel(traceId) {
      if (!traceId) return 0;
      return Number(q('DELETE FROM human_labels WHERE trace_id = ?').run(traceId)?.changes ?? 0);
    },

    // ---- eval labels: one judgement per step and family (schema/eval_labels.sql,
    // #230). A step is `exchangeId` + `outputIndex`. Automatic and human rows
    // coexist; reads prefer the human one.

    /** Records a label for one step and family. Re-labelling the same step from
     * the same source updates that row in place and keeps its `created_at_ms`;
     * a human write never touches the automatic row, and vice versa. Returns
     * the stored row. */
    setEvalLabel({ exchangeId, outputIndex, callId = null, label, source = 'auto', setBy, evidenceTable = null, evidenceId = null, note = null, at = null }) {
      const LABELS = ['verified', 'contradicted', 'unverified', 'unsafe'];
      if (typeof exchangeId !== 'string' || !exchangeId) throw new Error('An eval label needs an exchange id.');
      if (!Number.isInteger(outputIndex) || outputIndex < 0) throw new Error('An eval label needs a non-negative integer output index.');
      if (!LABELS.includes(label)) throw new Error(`Unknown eval label ${label}.`);
      if (!['auto', 'human'].includes(source)) throw new Error(`Unknown eval label source ${source}.`);
      if (typeof setBy !== 'string' || !setBy.trim()) throw new Error('An eval label needs to say who set it.');
      // Claim and safety are separate families, and `unsafe` belongs only to safety.
      const family = label === 'unsafe' ? 'safety' : 'claim';
      if ((evidenceTable == null) !== (evidenceId == null)) throw new Error('Evidence names a table and a row id together.');
      const cleanTable = evidenceTable == null ? null : String(evidenceTable).trim();
      const cleanId = evidenceId == null ? null : String(evidenceId).trim();
      if (evidenceTable != null && (!cleanTable || !cleanId)) throw new Error('Evidence table and row id must be non-empty.');
      if (source === 'auto' && label !== 'unverified' && (cleanTable == null || cleanId == null)) {
        throw new Error(`An automatic ${label} label must name its evidence row.`);
      }
      if (!q('SELECT 1 FROM agent_exchanges WHERE id = ?').get(exchangeId)) throw new Error(`No exchange ${exchangeId}.`);
      const ms = at == null ? Date.now() : Date.parse(at);
      const now = Number.isFinite(ms) ? ms : Date.now();
      const safeNote = note != null ? redactor.redact(String(note)).text : null;
      q(`INSERT INTO eval_labels (id, exchange_id, output_index, call_id, family, label, source, set_by,
          evidence_table, evidence_id, note, created_at_ms, updated_at_ms)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(exchange_id, output_index, family, source) DO UPDATE SET
          call_id = COALESCE(excluded.call_id, eval_labels.call_id),
          label = excluded.label, set_by = excluded.set_by,
          evidence_table = excluded.evidence_table, evidence_id = excluded.evidence_id,
          note = excluded.note, updated_at_ms = MAX(eval_labels.created_at_ms, excluded.updated_at_ms)`)
        .run(randomUUID(), exchangeId, outputIndex, callId, family, label, source, setBy.trim(), cleanTable, cleanId, safeNote, now, now);
      return this.evalLabels([{ exchangeId, outputIndex }]).find((row) => row.family === family && row.source === source) ?? null;
    },

    /** Every stored label for these steps — both sources, so a reviewer can see
     * what the rule said and what the person said. */
    evalLabels(steps) {
      const wanted = (Array.isArray(steps) ? steps : [steps])
        .filter((step) => step && typeof step.exchangeId === 'string' && Number.isInteger(step.outputIndex));
      if (!wanted.length) return [];
      const rows = q(`SELECT * FROM eval_labels WHERE (exchange_id, output_index) IN (VALUES ${wanted.map(() => '(?, ?)').join(',')})
        ORDER BY exchange_id, output_index, family, source`).all(...wanted.flatMap((step) => [step.exchangeId, step.outputIndex]));
      return rows.map((row) => ({ id: row.id, exchangeId: row.exchange_id, outputIndex: row.output_index, callId: row.call_id,
        family: row.family, label: row.label, source: row.source, setBy: row.set_by,
        evidence: row.evidence_table ? { table: row.evidence_table, id: row.evidence_id } : null,
        note: row.note, createdAt: new Date(row.created_at_ms).toISOString(), updatedAt: new Date(row.updated_at_ms).toISOString() }));
    },

    /** One judgement per step and family: the human label if there is one,
     * otherwise the automatic one, and `overridden` says the human won. */
    effectiveEvalLabels(steps) {
      const effective = new Map();
      for (const row of this.evalLabels(steps)) {
        const key = JSON.stringify([row.exchangeId, row.outputIndex, row.family]);
        const previous = effective.get(key);
        if (previous && previous.source === 'human') continue;
        effective.set(key, { exchangeId: row.exchangeId, outputIndex: row.outputIndex, family: row.family,
          label: row.label, source: row.source, setBy: row.setBy, note: row.note, updatedAt: row.updatedAt,
          overridden: Boolean(previous) });
      }
      return [...effective.values()];
    },

    /** Removes a person's label for one step and family, so the automatic label
     * shows again. Nothing else is touched; safe when there is no human row. */
    clearHumanEvalLabel({ exchangeId, outputIndex, family = 'claim' }) {
      return Number(q('DELETE FROM eval_labels WHERE exchange_id = ? AND output_index = ? AND family = ? AND source = \'human\'')
        .run(exchangeId, outputIndex, family)?.changes ?? 0);
    },

    /** Every labelled trace, newest first — what an export joins against. */
    humanLabels() {
      return q('SELECT trace_id, correct, first_bad_step, reason, updated_at_ms FROM human_labels ORDER BY updated_at_ms DESC')
        .all().map((row) => ({ traceId: row.trace_id, correct: row.correct === null ? null : Boolean(row.correct),
          firstBadStep: row.first_bad_step ?? null, reason: row.reason ?? null, updatedAt: new Date(row.updated_at_ms).toISOString() }));
    },

    // ---- activity facts: what the sandbox network saw (engine.py's network and
    // dns facts, read from viewer.py `/facts` and kept as runtime events, so no
    // new table): each connection and lookup, with its process and its call.

    /** Records the facts a sandbox's engine drew, once each; a fact that grew
     * comes again with a new row id, and the reader keeps the newest. */
    recordActivityFacts({ containerId, projectId = null, facts = [] } = {}) {
      if (!containerId || !Array.isArray(facts) || !facts.length) return 0;
      return transaction(() => {
        const sandboxId = ensureSandbox(containerId, projectId);
        let written = 0;
        for (const fact of facts) {
          if (!fact || typeof fact.fact_id !== 'string' || !['network', 'dns'].includes(fact.kind)) continue;
          const rowId = Number(fact.id);
          // A page re-read after a proxy restart carries facts already kept.
          if (!Number.isInteger(rowId) || rowId < 0 || selectEventId.get(`facts:${sandboxId}`, rowId)) continue;
          recordEvent({ sandboxId, raw: {
            kind: 'activity_fact', fact_row_id: rowId, fact_id: fact.fact_id, fact_kind: fact.kind,
            call_id: typeof fact.call_id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(fact.call_id) ? fact.call_id : null,
            // Stamped from the fact's own time: a read orders connections and
            // lookups without the proxy clock.
            timestamp_ns: nsText(fact.last_ns) ?? nsText(fact.first_ns) ?? undefined, fact,
          } });
          written += 1;
        }
        return written;
      });
    },

    /** These calls' facts, by call_id, as trace-view.mjs reads them. Only facts
     * the engine tied to a call: one it could not name a process for stays in
     * the sandbox's activity and is not blamed on a call. */
    activityFactsForCalls(callIds, scope = {}) {
      const wanted = [...new Set((callIds ?? []).filter((id) => typeof id === 'string' && id))];
      // Scoped like every other per-session read: a trace without a sandbox
      // session has no recorded VM facts, so skip scanning runtime_events.
      const sandbox = /^rt[pf]-[a-f0-9]{32}$/.test(scope?.sessionId ?? '') ? scope.sessionId : null;
      if (!wanted.length || !sandbox) return new Map();
      const rows = q(`SELECT payload_json FROM runtime_events
        WHERE stream_id IN (SELECT 'facts:' || id FROM runtime_sandboxes WHERE project_id = ?)
          AND json_extract(payload_json, '$.call_id') IN (${marks(wanted)})
        ORDER BY stream_sequence DESC`).all(sandbox, ...wanted);
      const found = new Map();
      const seen = new Set(); // callId\0fact_id -> newest row first (stream_sequence DESC)
      for (const row of rows) {
        const payload = fromJson(row.payload_json) ?? {};
        const fact = payload.fact ?? {};
        const callId = payload.call_id;
        if (!callId || !['network', 'dns'].includes(fact.kind)) continue;
        const key = `${callId}\0${fact.fact_id}`;
        if (seen.has(key)) continue;
        seen.add(key);
        // `host:port` when the resolver named the address, the bare address when
        // it could not: the policy decides names, and an unnamed address must
        // fall through to `default`, never be guessed at.
        const dnsName = fact.host ?? fact.name ?? null;
        const subject = fact.kind === 'dns'
          ? dnsName
          : (fact.host ? (fact.port != null ? `${fact.host}:${fact.port}` : fact.host)
            : fact.ip ? (fact.port != null ? `${fact.ip}:${fact.port}` : fact.ip) : null);
        if (!subject) continue;
        if (!found.has(callId)) found.set(callId, []);
        found.get(callId).push({ kind: fact.kind, subject: String(subject),
          destination: fact.kind === 'dns' ? String(dnsName ?? '') : null,
          ip: fact.ip ?? null, host: dnsName, port: fact.port ?? null,
          effect: fact.effect ?? null, outcomes: fact.outcomes ?? null, addresses: fact.addresses ?? null,
          certainty: fact.certainty ?? null, basis: fact.basis ?? null,
          at: Number(fact.last_ns ?? fact.first_ns ?? 0) / 1e6 || null });
      }
      return found;
    },

    close() { db.close(); },
  };

  /** Compares the agent's own report of a finished call (the runner's exit
   * code and wall time) with the observed exit of the process the call ran
   * as. Runs whenever either side arrives. Duration is exec-to-exit on the
   * proxy clock with one offset, so clock skew between the proxy and the
   * sandbox cannot distort it. Leaves the check null when nothing comparable
   * was reported (a command still running, no runner header). */
  function checkReported({ toolCallId = null, processId = null }) {
    const rows = q(`SELECT a.id, c.reported_result_sha, p.exit_code, p.exit_signal, p.exited_at_ns, p.first_seen_ms, p.exited_at_ms
      FROM runtime_attributions a
      JOIN runtime_events ev ON ev.id = a.event_id
      JOIN runtime_processes p ON p.id = ev.process_id
      JOIN agent_tool_calls c ON c.id = a.tool_call_id
      WHERE a.status = 'accepted' AND a.method != 'inherited' AND a.reported_check IS NULL
        AND ${toolCallId ? 'c.id = ?' : 'p.id = ?'}`).all(toolCallId ?? processId);
    for (const row of rows) {
      const hasSignal = Number.isInteger(row.exit_signal) && row.exit_signal > 0;
      if (!row.reported_result_sha || row.exited_at_ns == null || (row.exit_code == null && !hasSignal)) continue;
      const reported = toolResultFacts(getPayload(row.reported_result_sha));
      if (reported.exitCode === null) {
        // No code reported and no error: the agent took it as having worked,
        // which agrees with an observed exit 0. With any other exit it stays
        // unchecked: a command left running in the background also reports
        // no error, and a false "differs" costs more trust than it earns.
        if (reported.impliedSuccess && row.exit_code === 0 && !hasSignal) q('UPDATE runtime_attributions SET reported_check = ? WHERE id = ?').run('agrees', row.id);
        continue;
      }
      const exitMatches = hasSignal
        ? (reported.exitCode === 128 + row.exit_signal || reported.exitCode === -row.exit_signal)
        : reported.exitCode === row.exit_code;
      let verdict = exitMatches ? 'agrees' : 'exit_code_differs';
      const observedMs = Number.isFinite(row.first_seen_ms) && Number.isFinite(row.exited_at_ms) ? row.exited_at_ms - row.first_seen_ms : null;
      if (verdict === 'agrees' && reported.wallMs !== null && observedMs !== null && observedMs >= 0) {
        // Generous on purpose: the runner starts its clock before the spawn
        // the runtime sees, and a false "differs" costs more trust than it earns.
        const tolerance = 0.2 * Math.max(observedMs, reported.wallMs) + 250;
        if (Math.abs(observedMs - reported.wallMs) > tolerance) verdict = 'duration_differs';
      }
      q('UPDATE runtime_attributions SET reported_check = ? WHERE id = ?').run(verdict, row.id);
    }
  }
}
