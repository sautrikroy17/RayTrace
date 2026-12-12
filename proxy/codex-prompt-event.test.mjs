import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { openEvidenceStore } from './evidence-store.mjs';
import { codexPromptExchange } from './codex-prompt-event.mjs';
import { readTraces } from './trace-view.mjs';

const SANDBOX = `rtp-${'a'.repeat(32)}`;
const FORK = `rtf-${'b'.repeat(32)}`;
const SESSION = '12345678-1234-1234-1234-123456789abc';
const note = { session_id: SESSION, turn_id: 'turn_42', model: 'gpt-test', prompt: 'Show me the project files' };

const freePort = () => new Promise((resolve) => {
  const srv = createNetServer().listen(0, '127.0.0.1', () => {
    const { port } = srv.address();
    srv.close(() => resolve(port));
  });
});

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
  assert.equal(codexPromptExchange(FORK, note, { startedAt: '2026-01-02T00:00:00.000Z' })?.session_id, FORK);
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
  const received = [];
  const server = createHttpServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received.push({ path: req.url, token: req.headers['x-raytace-sandbox-token'], body: JSON.parse(Buffer.concat(chunks).toString()) });
    res.writeHead(202).end();
  });
  try {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    const { port } = server.address();
    const hook = fileURLToPath(new URL('../worker/sandbox/codex-hook.mjs', import.meta.url));
    const runHook = (extraEnv = {}) => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [hook], { env: { ...process.env, HOME: dir, RAYTRACE_BROKER: `http://127.0.0.1:${port}`, ...extraEnv }, stdio: ['pipe', 'ignore', 'ignore'] });
      child.once('error', reject);
      child.once('close', resolve);
      child.stdin.end(JSON.stringify({ hook_event_name: 'UserPromptSubmit', ...note }));
    });
    assert.equal(await runHook({ RAYTRACE_SESSION: SANDBOX }), 0);
    assert.equal(await runHook({ RAYTRACE_SESSION: FORK }), 0);
    assert.deepEqual(received, [
      { path: '/raytace/ingest/codex', token, body: note },
      { path: '/raytace/ingest/codex', token, body: { ...note, fork: FORK } },
    ]);
  } finally {
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test('sandbox bridge files Codex fork prompts under the fork and rejects unknown fork IDs', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'raytrace-codex-fork-'));
  const home = join(dir, 'raytrace');
  const root = fileURLToPath(new URL('..', import.meta.url));
  const token = 'b'.repeat(48);
  const proxyPort = await freePort();
  const bridgePort = await freePort();
  const forkStarted = '2026-02-01T12:00:00.000Z';
  await mkdir(home, { recursive: true });
  await writeFile(join(home, 'config.env'), `RAYTACE_PORT=${proxyPort}\n`);
  await writeFile(join(home, 'sandboxes.json'), JSON.stringify({
    [SANDBOX]: { name: 'codex-box', token, created: '2026-01-01T00:00:00.000Z' },
  }));

  const store = openEvidenceStore(join(home, 'evidence.db'));
  store.saveExperiment({
    id: FORK,
    kind: 'fork',
    parent: SANDBOX,
    created_at: forkStarted,
    status: 'running',
    exchange_id: 'ex-parent-1',
  });
  store.close();

  const baseEnv = { ...process.env, HOME: dir, USERPROFILE: dir, RAYTRACE_HOME: home, RAYTRACE_NO_UPDATE_CHECK: '1' };
  const envRun = spawnSync(process.execPath, ['--input-type=module', '-e',
    "const { proxyEnv } = await import(process.argv[1]); process.stdout.write(JSON.stringify(proxyEnv()));",
    pathToFileURL(join(root, 'src', 'config.mjs')).href], { env: baseEnv, encoding: 'utf8' });
  assert.equal(envRun.status, 0, envRun.stderr);
  const proxy = spawn(process.execPath, [join(root, 'proxy', 'raytace-proxy.mjs')], {
    cwd: home,
    env: { ...JSON.parse(envRun.stdout), RAYTRACE_BRIDGE_PORT: String(bridgePort), RAYTACE_GVISOR_FORWARDER: '0', RAYTACE_ARCHIVE_JSONL: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(async () => {
    proxy.kill('SIGKILL');
    await Promise.race([new Promise((resolve) => proxy.once('exit', resolve)), new Promise((resolve) => setTimeout(resolve, 5000))]);
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  await new Promise((resolve, reject) => {
    proxy.stdout.on('data', (chunk) => { if (String(chunk).includes('Sandbox bridge listening')) resolve(); });
    proxy.once('exit', (code) => reject(new Error(`proxy exited ${code}`)));
  });

  const unknownFork = `rtf-${'f'.repeat(32)}`;
  const rejected = await fetch(`http://127.0.0.1:${bridgePort}/raytace/ingest/codex`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-raytace-sandbox-token': token },
    body: JSON.stringify({ ...note, fork: unknownFork }),
  });
  assert.equal(rejected.status, 403);
  assert.deepEqual(await rejected.json(), { error: 'Unknown Playground fork.' });

  const malformed = await fetch(`http://127.0.0.1:${bridgePort}/raytace/ingest/codex`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-raytace-sandbox-token': token },
    body: JSON.stringify({ ...note, fork: 'not-a-fork' }),
  });
  assert.equal(malformed.status, 403);

  const accepted = await fetch(`http://127.0.0.1:${bridgePort}/raytace/ingest/codex`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-raytace-sandbox-token': token },
    body: JSON.stringify({ ...note, fork: FORK }),
  });
  assert.equal(accepted.status, 202, await accepted.text());

  const secret = 'ghp_1234567890abcdef1234567890abcdef1234';
  const secretPrompt = await fetch(`http://127.0.0.1:${bridgePort}/raytace/ingest/codex`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-raytace-sandbox-token': token },
    body: JSON.stringify({ ...note, turn_id: 'turn_secret', prompt: `Use token ${secret}` }),
  });
  assert.equal(secretPrompt.status, 202, await secretPrompt.text());

  const archive = await readFile(join(home, 'events.jsonl'), 'utf8');
  assert.ok(!archive.includes(secret), 'JSONL archive must redact secrets from Codex prompts');
  assert.ok(archive.includes('[REDACTED:github_token]'));

  const readStore = openEvidenceStore(join(home, 'evidence.db'), { readOnly: true });
  try {
    const traces = await readTraces(readStore, { includeHistory: true, evidence: false });
    assert.equal(traces.length, 2);
    const forkTrace = traces.find((item) => item.forkId === FORK);
    assert.ok(forkTrace);
    assert.equal(forkTrace.sandboxId, FORK);
    assert.equal(forkTrace.title, note.prompt);
  } finally {
    readStore.close();
  }
});
