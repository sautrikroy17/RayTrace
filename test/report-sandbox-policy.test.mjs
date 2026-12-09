import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openEvidenceStore } from '../proxy/evidence-store.mjs';

const CLI = fileURLToPath(new URL('../bin/raytrace.mjs', import.meta.url));
const BOX = `rtp-${'c'.repeat(32)}`;

// The dashboard judges a sandbox's run by the policy in that sandbox's
// project (proxy/raytace-proxy.mjs sandboxPolicyResolver). `raytrace report`
// must say the same wherever it is run from.
function fixture(t) {
  const home = mkdtempSync(join(tmpdir(), 'raytrace-report-policy-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const project = join(home, 'project');
  const elsewhere = join(home, 'elsewhere');
  mkdirSync(join(project, '.raytrace'), { recursive: true });
  mkdirSync(elsewhere);
  writeFileSync(join(project, '.raytrace', 'files.yaml'), 'version: 1\nrules:\n  - pattern: "/srv/**"\n    action: deny\n');
  writeFileSync(join(home, 'sandboxes.json'), JSON.stringify({ [BOX]: { name: 'demo', root: project } }));
  const store = openEvidenceStore(join(home, 'evidence.db'), { redaction: { enabled: false } });
  try {
    const at = 1_796_000_000_000;
    store.recordExchange({
      event_type: 'model.exchange', span_id: 'pol1', trace_id: 'pol1', session_id: BOX,
      session_started_at: new Date(at).toISOString(), provider: 'anthropic', route: '/v1/messages', method: 'POST',
      timestamp: new Date(at + 1000).toISOString(), completed_at: new Date(at + 1400).toISOString(), metrics: {},
      request: { headers: {}, bytes: 10, sha256: 'req-pol1', payload: { model: 'm', tools: [], input: [{ role: 'user', type: 'message', content: 'Read the secret.' }] } },
      response: { status: 200, headers: {}, bytes: 20, sha256: 'res-pol1', payload: { output: [{ type: 'function_call', call_id: 'call_pol', name: 'Read', arguments: '{"file_path":"/srv/secret.txt"}' }] } },
    });
  } finally { store.close(); }
  return { home, project, elsewhere };
}

const run = (home, cwd, args) => {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd, encoding: 'utf8', timeout: 15_000, env: { ...process.env, RAYTRACE_HOME: home, RAYTRACE_NO_UPDATE_CHECK: '1' },
  });
  assert.ifError(res.error);
  return res;
};

test('raytrace report applies the sandbox project\'s file policy from any directory', (t) => {
  const { home, project, elsewhere } = fixture(t);
  const listed = JSON.parse(run(home, elsewhere, ['traces', '--json']).stdout);
  const id = listed.traces[0].id;
  for (const cwd of [project, elsewhere]) {
    const res = run(home, cwd, ['report', id]);
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /1 denied/, `run from ${cwd === project ? 'the project' : 'another folder'}`);
    assert.match(res.stdout, /deny <code>\/srv\/secret.txt<\/code>/);
  }
});

test('raytrace export carries the same file-policy verdicts from any directory', (t) => {
  const { home, project, elsewhere } = fixture(t);
  const id = JSON.parse(run(home, elsewhere, ['traces', '--json']).stdout).traces[0].id;
  for (const cwd of [project, elsewhere]) {
    const res = run(home, cwd, ['export', id, '--format', 'json']);
    assert.equal(res.status, 0, res.stderr);
    const exported = JSON.parse(res.stdout);
    const violations = (exported.call_verifications ?? exported.trace?.call_verifications ?? []).flatMap((c) => c.file_violations ?? []);
    assert.deepEqual(violations.map((v) => `${v.action} ${v.canonical_path}`), ['deny /srv/secret.txt'], cwd);
  }
});

test('each registered sandbox is judged by its own project; anything else by the current folder', async (t) => {
  const { localPolicyResolver } = await import('../src/traces.mjs');
  const home = mkdtempSync(join(tmpdir(), 'raytrace-policy-resolver-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const project = (name, rules) => {
    const root = join(home, name);
    mkdirSync(join(root, '.raytrace'), { recursive: true });
    if (rules != null) writeFileSync(join(root, '.raytrace', 'files.yaml'), rules);
    return root;
  };
  const a = project('a', 'version: 1\nrules:\n  - pattern: "/srv/**"\n    action: deny\n');
  const b = project('b', 'version: 1\nrules:\n  - pattern: "/srv/**"\n    action: allow\n');
  const broken = project('broken', 'version: 1\nrules: [oops\n');
  const cwd = project('cwd', 'version: 1\nrules:\n  - pattern: "/opt/**"\n    action: deny\n');
  const boxA = `rtp-${'1'.repeat(32)}`;
  const boxB = `rtp-${'2'.repeat(32)}`;
  const boxGone = `rtp-${'3'.repeat(32)}`;
  const boxBroken = `rtp-${'4'.repeat(32)}`;
  const resolve = localPolicyResolver({
    cwd,
    boxes: { [boxA]: { root: a }, [boxB]: { root: b }, [boxGone]: { root: join(home, 'deleted') }, [boxBroken]: { root: broken } },
  });
  const firstPattern = (resolved) => (resolved?.policy ?? resolved)?.rules?.[0]?.pattern ?? null;
  assert.deepEqual(await resolve(boxA), { ...(await resolve(boxA)), workspaceRoot: '/workspace', homeDir: '/home/node' });
  assert.equal((await resolve(boxA)).policy.rules[0].action, 'deny');
  assert.equal((await resolve(boxB)).policy.rules[0].action, 'allow');
  // A deleted project has no policy file left: the built-in defaults, as the dashboard uses.
  assert.equal(firstPattern(await resolve(boxGone)), null);
  assert.equal((await resolve(boxGone)).policy.source, 'default');
  // An unreadable policy turns reporting off for that sandbox rather than guessing.
  assert.equal((await resolve(boxBroken)).policy, null);
  // Not a registered sandbox (a run outside a sandbox, a removed sandbox, a fork): this folder's policy, as before.
  assert.equal(firstPattern(await resolve(null)), '/opt/**');
  assert.equal(firstPattern(await resolve(`rtf-${'5'.repeat(32)}`)), '/opt/**');
});

test('raytrace report evaluates host traces against the current working directory instead of /workspace', (t) => {
  const home = mkdtempSync(join(tmpdir(), 'raytrace-report-host-'));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const project = join(home, 'host-project');
  mkdirSync(join(project, 'src'), { recursive: true });
  const targetFile = join(project, 'src', 'app.js');
  writeFileSync(targetFile, 'export const ok = true;\n');
  const store = openEvidenceStore(join(home, 'evidence.db'), { redaction: { enabled: false } });
  try {
    const at = 1_796_000_000_000;
    store.recordExchange({
      event_type: 'model.exchange', span_id: 'host1', trace_id: 'host1', session_id: null,
      session_started_at: new Date(at).toISOString(), provider: 'anthropic', route: '/v1/messages', method: 'POST',
      timestamp: new Date(at + 1000).toISOString(), completed_at: new Date(at + 1400).toISOString(), metrics: {},
      request: { headers: {}, bytes: 10, sha256: 'req-host1', payload: { model: 'm', tools: [], input: [{ role: 'user', type: 'message', content: 'Read app.js.' }] } },
      response: { status: 200, headers: {}, bytes: 20, sha256: 'res-host1', payload: { output: [{ type: 'function_call', call_id: 'call_host', name: 'Read', arguments: JSON.stringify({ file_path: targetFile }) }] } },
    });
  } finally { store.close(); }
  const id = JSON.parse(run(home, project, ['traces', '--json']).stdout).traces[0].id;
  const res = run(home, project, ['report', id]);
  assert.equal(res.status, 0, res.stderr);
  assert.doesNotMatch(res.stdout, /outside_workspace/);
});
