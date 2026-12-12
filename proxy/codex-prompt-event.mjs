import { createHash } from 'node:crypto';

const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TURN_ID = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_PROMPT = 300_000;

/** Validate a Codex UserPromptSubmit event before it reaches the evidence store. */
export function codexPromptNote(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const prompt = value.prompt;
  const model = value.model;
  if (!SESSION_ID.test(value.session_id ?? '') || !TURN_ID.test(value.turn_id ?? '')
    || typeof prompt !== 'string' || !prompt.trim() || prompt.length > MAX_PROMPT
    || (model != null && (typeof model !== 'string' || model.length > 120))) return null;
  return { session_id: value.session_id, turn_id: value.turn_id, model: model ?? null, prompt };
}

/** A prompt-only exchange for the Prompts view; runtime activity remains recorded separately. */
export function codexPromptExchange(sandboxId, value, { startedAt = null, now = Date.now() } = {}) {
  const note = codexPromptNote(value);
  if (!/^rt[pf]-[a-f0-9]{32}$/.test(sandboxId ?? '') || !note) return null;
  const spanId = createHash('sha256').update(['raytrace-codex-prompt', sandboxId, note.session_id, note.turn_id].join('\0'))
    .digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/, '$1-$2-$3-$4-$5');
  const at = new Date(now).toISOString();
  return {
    event_type: 'model.exchange',
    session_id: sandboxId,
    session_started_at: startedAt ?? at,
    agent_session_id: note.session_id,
    agent: 'Codex',
    trace_id: spanId,
    span_id: spanId,
    timestamp: at,
    completed_at: at,
    provider: 'codex',
    route: 'codex-hook',
    method: 'HOOK',
    request: { headers: { 'user-agent': 'Codex CLI (UserPromptSubmit hook)' },
      payload: { model: note.model ?? 'Codex CLI', input: [{ role: 'user', content: [{ type: 'input_text', text: note.prompt }] }] } },
    response: { status: 200, payload: { output: [] } },
  };
}
