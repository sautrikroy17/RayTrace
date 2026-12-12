import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { openEvidenceStore } from './evidence-store.mjs';
import { codexPromptExchange } from './codex-prompt-event.mjs';
import { readTraces } from './trace-view.mjs';

const SANDBOX = `rtp-${'a'.repeat(32)}`;
const SESSION = '12345678-1234-1234-1234-123456789abc';
const note = { session_id: SESSION, turn_id: 'turn_42', model: 'gpt-test', prompt: 'Show me the project files' };

test('a Codex prompt hook event is stored and listed once on the Prompts trace', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'raytrace-codex-event-'));
  const store = openEvidenceStore(join(dir, 'evidence.db'));
  try {
    const event = codexPromptExchange(SANDBOX, note, { startedAt: '2026-01-01T00:00:00.000Z', now: 1_767_225_600_000 });
    assert.ok(event);
    assert.equal(event.agent, 'Codex');
    assert.equal(event.agent_session_id, SESSION);
    assert.equal(event.request.payload.input[0].content[0].text, note.prompt);
    assert.equal(codexPromptExchange(SANDBOX, note).span_id, event.span_id, 'retries use the same exchange ID');
    assert.equal(codexPromptExchange(SANDBOX, { ...note, session_id: '../outside' }), null);

    store.recordExchange(event);
    store.recordExchange(event);
    const traces = await readTraces(store, { includeHistory: true, evidence: false });
    assert.equal(traces.length, 1);
    assert.equal(traces[0].title, note.prompt);
    assert.equal(traces[0].agent, 'Codex');
    assert.equal(traces[0].sandboxId, SANDBOX);
  } finally {
    store.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test('the sandbox Codex hook sends UserPromptSubmit through the local authenticated bridge', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'raytrace-codex-hook-'));
  const token = 'sandbox-token-test';
  await mkdir(join(dir, '.raytace'));
  await writeFile(join(dir, '.raytace', 'sandbox-token'), token);
  let resolveRequest;
  const received = new Promise((resolve) => { resolveRequest = resolve; });
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    resolveRequest({ path: req.url, token: req.headers['x-raytace-sandbox-token'], body: JSON.parse(Buffer.concat(chunks).toString()) });
    res.writeHead(202).end();
  });
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const { port } = server.address();
    const hook = fileURLToPath(new URL('../worker/sandbox/codex-hook.mjs', import.meta.url));
    const child = spawn(process.execPath, [hook], { env: { ...process.env, HOME: dir, RAYTRACE_BROKER: `http://127.0.0.1:${port}` }, stdio: ['pipe', 'ignore', 'ignore'] });
    child.stdin.end(JSON.stringify({ hook_event_name: 'UserPromptSubmit', ...note }));
    const [exitCode, captured] = await Promise.all([
      new Promise((resolve, reject) => { child.once('error', reject); child.once('close', resolve); }),
      received,
    ]);
    assert.equal(exitCode, 0);
    assert.deepEqual(captured, { path: '/raytace/ingest/codex', token, body: note });
  } finally {
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});
