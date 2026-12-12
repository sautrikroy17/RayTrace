// `raytrace sandbox … --local`: sandboxes on this machine, in a Lima Linux VM.
//
// Your project never leaves the machine. The VM runs each sandbox as a Docker
// container under gVisor; the collector beside it (worker/sandbox) records the
// commands, files and connections it makes, independently of the agent, and the
// dashboard shows them, read from the evidence viewer. Claude Code sends
// transcripts and Codex sends submitted prompts to this CLI's proxy through
// the sandbox bridge (proxy/sandbox-bridge.mjs), so their sessions show locally.
//
// Lima picks the VM type for the host: macOS and Linux work; Windows is
// experimental. Sign in to Claude Code or Codex inside the sandbox: no key is
// passed in from here.
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, join, posix } from 'node:path';
import { AGENTS } from './agents.mjs';
import { paths } from './paths.mjs';
import { portInUse, runningPid, start as startProxy, stop as stopProxy } from './proxy-process.mjs';
import { formatAge } from './text-safe.mjs';
import { bridgePortOf, portOf, readConfig } from './config.mjs';
import { ensureToken } from '../proxy/local-token.mjs';
import { viewerTokenFor } from '../proxy/request-policy.mjs';
import { LIMA_VERSION, canDownload, checks, downloadLima, findLima } from './lima.mjs';
import { maybeStarPrompt } from './star.mjs';
import { SANDBOX_HOME, filePolicyForProject } from './file-policy-enforce.mjs';
import { connectScript, localRepo } from './github.mjs';

const say = (line = '') => console.log(line);
const VM = 'raytrace';
const ID = /^rtp-[a-f0-9]{32}$/;
// How a local sandbox is named on the command line: unique among them.
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SOURCE = join(paths.root, 'worker', 'sandbox');
const HOOK = join(SOURCE, 'claude-hook.mjs');
const REGISTRY = join(paths.home, 'sandboxes.json');
// Where the proxy keeps each sandbox's copy of its Claude Code transcripts,
// and where the first local sandboxes' bridge kept them.
const transcripts = (id) => join(paths.home, 'claude-code', id);
const earlierTranscripts = (id) => join(paths.home, 'sandboxes', id, 'claude');
// Logs kept when a sandbox is destroyed without them.
const ARCHIVE = join(paths.home, 'archive');
// What the VM's setup was last run from; a CLI upgrade that changes it runs setup again.
const SETUP_MARK = '/etc/raytace/cli-setup';
// Lima's and the VM setup's own output, which is long: shown only when a step fails.
const VM_LOG = join(paths.logs, 'sandbox-vm.log');

/** Local sandboxes this CLI made: id → {name, root, token, created}. */
export function registry() {
  let text;
  try { text = readFileSync(REGISTRY, 'utf8'); } catch (error) {
    if (error.code === 'ENOENT') return {};
    throw new Error(`Cannot read local sandbox registry ${REGISTRY}: ${error.message}`, { cause: error });
  }
  try {
    const boxes = JSON.parse(text);
    if (!boxes || typeof boxes !== 'object' || Array.isArray(boxes)) throw new Error('expected an object');
    return boxes;
  } catch (error) {
    throw new Error(`Invalid local sandbox registry ${REGISTRY}; restore it from a backup before continuing.`, { cause: error });
  }
}
function save(boxes) {
  mkdirSync(paths.home, { recursive: true });
  const temporary = `${REGISTRY}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
  try {
    writeFileSync(temporary, `${JSON.stringify(boxes, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    renameSync(temporary, REGISTRY);
  } finally {
    rmSync(temporary, { force: true });
  }
}
const byName = (boxes, name) => Object.keys(boxes).find((id) => boxes[id].name === name);
export function resolveLocalSandboxId(ref, boxes = registry()) {
  return ref && Object.hasOwn(boxes, ref) ? ref : byName(boxes, ref);
}
/** Whether a sandbox id or name is one of this machine's local sandboxes. */
export const isLocal = (ref) => Boolean(ref && resolveLocalSandboxId(ref));

let lima = null;
/** The limactl to run: the user's own Lima, or the one RayTrace downloaded. */
function limactlBinary() {
  lima ??= findLima()?.binary;
  if (!lima) throw new Error('Lima is not set up. `raytrace sandbox create --local` sets it up; `raytrace doctor` says what is missing.');
  return lima;
}

const tail = (file, lines = 25) => { try { return readFileSync(file, 'utf8').trimEnd().split('\n').slice(-lines).join('\n'); } catch { return ''; } };

/**
 * Runs limactl. `inherit` gives it the terminal (a shell); `log` sends its
 * output to the VM log instead, and on failure shows the log's last lines.
 */
function limactl(args, { input, inherit = false, log = false, check = true } = {}) {
  let fd = null;
  if (log) {
    mkdirSync(paths.logs, { recursive: true });
    fd = openSync(VM_LOG, 'a');
    writeFileSync(fd, `\n=== ${new Date().toISOString()} limactl ${args.join(' ')} ===\n`);
  }
  let result;
  try {
    result = spawnSync(limactlBinary(), args, {
      input, stdio: inherit ? 'inherit' : [input === undefined ? 'ignore' : 'pipe', fd ?? 'pipe', fd ?? 'pipe'],
      encoding: inherit || log ? undefined : 'utf8', maxBuffer: 64 * 1024 * 1024,
    });
  } finally { if (fd !== null) closeSync(fd); }
  if (result.error) throw result.error;
  if (check && result.status !== 0) {
    const detail = log ? `${tail(VM_LOG)}\n(full log: ${VM_LOG})` : String(result.stderr ?? '').trim().split('\n').slice(-6).join('\n');
    throw new Error(`limactl ${args[0]} failed${detail ? `:\n${detail}` : ''}`);
  }
  return result;
}

/** A command in the VM as root: projects.py and setup.py run there. */
export const inVm = (args, options) => limactl(['shell', '--workdir', '/', VM, 'sudo', ...args], options);
const projects = (args, options) => inVm(['python3', '/opt/raytace/projects.py', ...args], options);

/** Removes the RayTrace VM and every local sandbox in it; false when there was none. */
export function deleteVm() {
  if (!findLima()?.binary || !vmStatus()) return false;
  limactl(['delete', '--force', VM], { log: true });
  return true;
}

export function vmStatus() {
  const listed = limactl(['list', '--format', '{{.Name}} {{.Status}}']).stdout;
  const line = listed.split('\n').find((row) => row.split(' ')[0] === VM);
  return line ? line.split(' ')[1] : null;
}

/** Every file setup.py installs from (the core/ package too), by path from SOURCE, sorted. */
export function setupFiles(folder = SOURCE, prefix = '') {
  const found = [];
  for (const entry of readdirSync(join(folder, prefix), { withFileTypes: true })) {
    // A __pycache__ or cache left by running the tests there is no part of what is installed.
    if (entry.name.startsWith('.') || entry.name === '__pycache__') continue;
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) found.push(...setupFiles(folder, path));
    else if (entry.isFile()) found.push(path);
  }
  return found.sort();
}

/** This CLI's package version, which is the sandbox core's. */
export const packageVersion = () => JSON.parse(readFileSync(join(paths.root, 'package.json'), 'utf8')).version;

export function setupVersion(folder = SOURCE) {
  const hash = createHash('sha256');
  for (const path of setupFiles(folder)) hash.update(path).update(readFileSync(join(folder, path)));
  return hash.digest('hex').slice(0, 16);
}

const VM_SETUP_TIMEOUT_MS = 15 * 60 * 1000;
const PROGRESS_INTERVAL_MS = 20_000;

const STAGE_PATTERNS = [
  [/download(?:ing)?\s+(?:the\s+)?image|attempting to download/i, 'downloading base Ubuntu image'],
  [/converting.*disk|creating instance|starting.*vm/i, 'preparing VM disk and instance'],
  [/waiting for (?:ssh|the essential requirement|hostagent)/i, 'booting VM and waiting for SSH'],
  [/cloud-init|user-data|provision/i, 'running initial VM provisioning'],
  [/gvisor|runsc/i, 'installing gVisor runtime in VM'],
  [/docker|pulling|building/i, 'building local sandbox image'],
];

/** Maps a raw Lima/setup log line to a short milestone label, or null. */
export function vmProgressStage(line) {
  const text = String(line ?? '').trim();
  if (!text) return null;
  for (const [pattern, label] of STAGE_PATTERNS) {
    if (pattern.test(text)) return label;
  }
  return null;
}

/** Builds an actionable recovery error when VM setup or startup fails or hangs. */
export function formatVmSetupError({ action = 'start', vmName = VM, status = null, logFile = VM_LOG, limactlCmd = 'limactl', detail = '', timedOut = false } = {}) {
  const header = status === 'Broken'
    ? `The RayTrace VM "${vmName}" is in a broken state from an incomplete setup.`
    : timedOut
      ? `Setting up the RayTrace VM "${vmName}" timed out during ${action}.`
      : `Could not ${action} the RayTrace VM "${vmName}".`;
  const lines = [header];
  if (detail) lines.push(detail);
  const reset = `${limactlCmd.includes(' ') ? JSON.stringify(limactlCmd) : limactlCmd} delete --force ${vmName}`;
  lines.push(
    '',
    'Next steps:',
    `  1. Inspect logs: ${logFile}`,
    '  2. Check host & VM status: raytrace doctor',
  );
  if (status && status !== 'Running') {
    lines.push(`  3. Reset the half-created VM and retry: ${reset} && raytrace sandbox create --local`);
  }
  return lines.join('\n');
}

function runLimaWithProgress(args, { stepLabel, timeoutMs = VM_SETUP_TIMEOUT_MS, intervalMs = PROGRESS_INTERVAL_MS, log = say } = {}) {
  mkdirSync(paths.logs, { recursive: true });
  appendFileSync(VM_LOG, `\n=== ${new Date().toISOString()} limactl ${args.join(' ')} ===\n`);
  const binary = limactlBinary();
  return new Promise((resolve, reject) => {
    const child = spawn(binary, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const started = Date.now();
    let lastStage = null;
    let partial = '';
    let timedOut = false;

    const reportElapsed = (stage = lastStage) => {
      const secs = Math.max(1, Math.round((Date.now() - started) / 1000));
      log(`  ... ${stepLabel}${stage ? `: ${stage}` : ''} (${secs}s)`);
    };

    const handleChunk = (chunk) => {
      const text = chunk.toString('utf8');
      appendFileSync(VM_LOG, text);
      partial += text;
      const parts = partial.split(/\r?\n/);
      partial = parts.pop() ?? '';
      for (const row of parts) {
        const stage = vmProgressStage(row);
        if (stage && stage !== lastStage) {
          lastStage = stage;
          reportElapsed(stage);
        }
      }
    };

    child.stdout.on('data', handleChunk);
    child.stderr.on('data', handleChunk);
    const heartbeat = setInterval(() => reportElapsed(), intervalMs);
    heartbeat.unref?.();
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGTERM');
      setTimeout(() => child.kill('SIGKILL'), 3000).unref?.();
    }, timeoutMs);
    timer.unref?.();

    const finish = (err, code) => {
      clearInterval(heartbeat);
      clearTimeout(timer);
      if (partial) appendFileSync(VM_LOG, `${partial}\n`);
      if (err) return reject(err);
      if (!timedOut && code === 0) return resolve();
      let currentStatus = null;
      try { currentStatus = vmStatus(); } catch { /* leave null */ }
      reject(new Error(formatVmSetupError({
        action: args[0] || 'setup',
        vmName: VM,
        status: currentStatus,
        logFile: VM_LOG,
        limactlCmd: binary,
        detail: tail(VM_LOG),
        timedOut,
      })));
    };

    child.on('error', (error) => finish(error, 1));
    child.on('close', (code) => finish(null, code ?? 1));
  });
}

/** The VM up, with gVisor, the collector and the sandbox image as this CLI ships them. */
async function ensureVm() {
  const status = vmStatus();
  if (status === 'Broken') {
    throw new Error(formatVmSetupError({
      action: 'start',
      vmName: VM,
      status,
      logFile: VM_LOG,
      limactlCmd: limactlBinary(),
    }));
  }
  if (!status) {
    say(`Creating the RayTrace VM "${VM}" (first time only: downloads Ubuntu and sets up the VM, a few minutes; log: ${VM_LOG})...`);
    await runLimaWithProgress(['start', '--name', VM, '--tty=false', join(SOURCE, 'lima.yaml')], { stepLabel: 'VM creation' });
  } else if (status !== 'Running') {
    say(`Starting the RayTrace VM "${VM}" (status: ${status})...`);
    await runLimaWithProgress(['start', '--tty=false', VM], { stepLabel: 'VM startup' });
  }
  const version = setupVersion();
  const installed = inVm(['cat', SETUP_MARK], { check: false }).stdout?.trim();
  if (installed !== version) await installInVm(version);
  // Through stdin: arguments are visible to every account in `ps`. Written each
  // time, so a new token or a rebuilt VM never leaves the viewer locked.
  inVm(['sh', '-c', 'umask 077; cat > /etc/raytace/viewer-token'], { input: `${viewerTokenFor(ensureToken(paths.home))}\n` });
}

async function installInVm(version) {
  say(`Installing gVisor, the evidence collector and the sandbox image in the VM (a few minutes; progress in ${VM_LOG})...`);
  inVm(['rm', '-rf', '/tmp/raytrace-sandbox-source']);
  limactl(['shell', '--workdir', '/', VM, 'mkdir', '-p', '/tmp/raytrace-sandbox-source']);
  limactl(['copy', '-r', `${SOURCE}/.`, `${VM}:/tmp/raytrace-sandbox-source/`]);
  // Only worker/sandbox is copied, not package.json: the core learns its version from this
  // (core.version()), which names the image it builds and what `projects.py version` reports.
  inVm(['sh', '-c', 'cat > /tmp/raytrace-sandbox-source/VERSION'], { input: `${packageVersion()}\n` });
  await runLimaWithProgress(['shell', '--workdir', '/', VM, 'sudo', 'python3', '/tmp/raytrace-sandbox-source/setup.py'], { stepLabel: 'VM image setup' });
  inVm(['sh', '-c', `echo ${version} > ${SETUP_MARK}`]);
}

/** Transcripts reach the dashboard through the proxy's sandbox bridge. */
async function ensureBridge() {
  try { await startProxy(); } catch (error) {
    say(`Note: the RayTrace proxy did not start (${error.message.split('\n')[0]}). `
      + 'Commands are still recorded in the VM; Claude Code transcripts reach the dashboard once `raytrace start` works.');
    return;
  }
  // A proxy from before local sandboxes is reused as it is, and has no bridge.
  const bridgePort = bridgePortOf(readConfig(), process.env, { allowZero: true });
  if (bridgePort > 0 && !(await portInUse(bridgePort))) {
    say('Note: the running RayTrace proxy has no sandbox bridge (it predates local sandboxes). '
      + 'Restart it so Claude Code sessions reach the dashboard: raytrace stop && raytrace start');
  }
}

/**
 * Before anything is packed or started: what this machine lacks for a local
 * sandbox, each with its fix, and Lima downloaded if the user agrees.
 */
export async function preflight(flags, { confirm, interactive }) {
  let vmRunning = false;
  try { vmRunning = Boolean(findLima()?.binary) && vmStatus() === 'Running'; } catch { /* reported below */ }
  const rows = await checks({ vmRunning });
  for (const { ok, label, detail } of rows) if (ok === null && label !== 'lima') say(`Note (${label}): ${detail}`);
  const failed = rows.filter((row) => row.ok === false);
  if (failed.length) {
    throw new Error(`This machine is not ready for local sandboxes:\n${failed.map((row) => `  ${row.label}: ${row.detail}${row.fix ? `\n    fix: ${row.fix}` : ''}`).join('\n')}`);
  }
  if (findLima()?.binary) return;
  if (!canDownload()) throw new Error('Local sandboxes need Lima: https://lima-vm.io/docs/installation/');
  const question = `Local sandboxes run in a Linux VM made with Lima (open source, Apache-2.0), which is not installed. `
    + `Download Lima ${LIMA_VERSION} (about 25-40 MB) into ${join(paths.home, 'lima')}? No admin rights needed.`;
  if (!flags.yes) {
    if (!interactive()) throw new Error(`${question}\nRun again with --yes to download it, or install Lima yourself: https://lima-vm.io/docs/installation/`);
    if (!(await confirm(question, true))) throw new Error('Not downloaded. Install Lima yourself to use local sandboxes: https://lima-vm.io/docs/installation/');
  }
  lima = (await downloadLima(say)).binary;
}

export const missingLocalSandboxMessage = (ref) => `No local sandbox named "${ref}". List them with: raytrace sandbox list --local`;
export const ambiguousLocalSandboxMessage = () => 'More than one local sandbox. Name one with: raytrace sandbox list --local';

/**
 * Applies the project's `.raytrace/files.yaml` to a sandbox: the hook refuses
 * the denied paths (reads included), the host locks the project files among
 * them, and the next start keeps the lock. A policy that cannot be read is
 * reported, never silently ignored.
 */
async function applyFilePolicy(id, root, files) {
  if (!root) return null;
  let prepared;
  try {
    prepared = filePolicyForProject({ projectRoot: root, files, homeDir: SANDBOX_HOME });
  } catch (error) {
    say(`File policy not applied: ${error.message}`);
    return null;
  }
  const readJson = (text) => {
    try { return JSON.parse(String(text ?? '').trim().split('\n').at(-1) || '{}'); } catch { return {}; }
  };
  const current = readJson(projects(['guardrails', id]).stdout);
  // `restricted` is the owner's list. Policy locks travel as `lockFiles`, so
  // removing a directory deny rule unlocks what it expanded to without ever
  // leaving those files on the owner's list.
  const restrictedNow = (current.restricted ?? []).filter((path) => typeof path === 'string');
  const applied = projects(['set-guardrails', id], {
    input: JSON.stringify({ ...prepared.guardrails, restricted: restrictedNow }),
  });
  const result = readJson(applied.stdout);
  if (prepared.plan.denied.length || prepared.plan.deniedOperations.length) {
    const locked = result.read_only?.length ?? 0;
    say(`File policy: ${prepared.plan.denied.length + prepared.plan.deniedOperations.length} path(s) refused`
      + `${locked ? `, ${locked} locked read-only` : ''}${prepared.plan.outsideDenied ? ', outside the project denied' : ''}.`);
  }
  return prepared;
}

/** A local sandbox's id, from its id or name; with neither, the only one there is. */
function pickId(ref) {
  const boxes = registry();
  if (ref) {
    const id = resolveLocalSandboxId(ref, boxes);
    if (!id) throw new Error(missingLocalSandboxMessage(ref));
    return id;
  }
  const ids = Object.keys(boxes);
  if (ids.length === 1) return ids[0];
  throw new Error(ids.length ? ambiguousLocalSandboxMessage()
    : 'No local sandboxes yet: raytrace sandbox create --local');
}

/** The new sandbox's name: --name, or the repository folder's; unique among local sandboxes. */
export function sandboxName(flags, root) {
  const name = flags.name ?? basename(root).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 64);
  if (!NAME.test(name)) throw new Error(`"${name}" cannot be a sandbox name: use letters, digits, dot, dash and underscore (up to 64), starting with a letter or digit.`);
  if (byName(registry(), name)) throw new Error(`There is already a local sandbox named ${name}. Pick another with --name, or destroy that one: raytrace sandbox destroy ${name}`);
  return name;
}

/** Best-effort cleanup when a newly created container fails initialization. */
function rollbackNewSandbox(id) {
  try {
    projects(['stop', id], { check: false });
    projects(['delete', id, '--confirm', id, '--forget-evidence']);
    const boxes = registry();
    if (id in boxes) {
      delete boxes[id];
      save(boxes);
    }
    return true;
  } catch {
    // Keep the registry entry when VM cleanup fails so `destroy` can still find it.
    return false;
  }
}

export async function create(name, { root, files, allFiles = files, skipped, total, archive, connect = null, agent = null }) {
  await ensureVm();
  const id = `rtp-${randomBytes(16).toString('hex')}`;
  const token = randomBytes(32).toString('base64url');
  const repo = connect?.repo ?? (root ? localRepo(root).repo : null);
  say(`Copying ${files.length} files (${(total / 1048576).toFixed(1)} MiB) from ${root} into a new sandbox`);
  if (skipped.length) say(`Left out (${skipped.length}): ${skipped.slice(0, 8).join(', ')}${skipped.length > 8 ? ', ...' : ''}`);
  projects(['create', id, '--archive', '-'], { input: archive });
  try {
    // Recorded before post-create steps so destroy can find it if cleanup fails.
    save({ ...registry(), [id]: { name, root, token, created: new Date().toISOString(), ...(repo ? { repo } : {}), ...(agent ? { agent } : {}) } });
    // Before the sandbox starts: that is when the host can make denied project
    // files immutable. `allFiles` includes files the pack left out, so a
    // glob-denied file still reaches the hook and the lock.
    await applyFilePolicy(id, root, allFiles);
    projects(['start', id]);
    projects(['enable-claude', id], { input: readFileSync(HOOK) });
    projects(['set-token', id], { input: token });
  } catch (err) {
    rollbackNewSandbox(id);
    throw err;
  }
  await ensureBridge();
  if (connect?.repo) {
    let res;
    try {
      const out = projects(['exec', id], { input: JSON.stringify({ argv: ['/bin/sh', '-c', connectScript({ repo: connect.repo, sandboxId: id, ref: connect.ref, commit: connect.commit })], mode: 'capture' }) }).stdout;
      res = JSON.parse(out.trim().split('\n').at(-1) || '{}');
    } catch (err) { res = { exit_code: null, output: err.message }; }
    if (res.exit_code !== 0) {
      // A failed clone leaves /workspace a Git repository with no commits, which a
      // second connect would leave as it is: the new sandbox is removed instead,
      // so the same command can simply be run again.
      const reason = String(res.output || 'the clone failed').trim();
      throw new Error(`Could not connect ${name} to GitHub (${connect.repo}): ${reason}\n`
        + (rollbackNewSandbox(id)
          ? 'The new sandbox was removed; your project folder is unchanged. Run the same command again once that is fixed.'
          : `The new sandbox ${name} (${id}) could not be removed. Remove it: raytrace sandbox destroy ${name}`));
    }
  }
  say(`\nLocal sandbox ${name} (${id}) is running.${repo ? ` GitHub relay: ${repo}` : ''}`);
  say(`${agent ? AGENTS[agent].name : 'Agent'} sessions in it go to your local dashboard; commands, files and connections are recorded in the VM.`);
  say(`Open it:  raytrace connect ${name}${agent ? ` --${agent}` : ''}`);
}

/** Derives a unique local sandbox name when branching without an explicit `--name`. */
export function defaultBranchName(parentName, boxes = registry()) {
  const base = `${String(parentName || 'sandbox').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[^A-Za-z0-9]+/, '').slice(0, 52)}-branch`;
  if (!byName(boxes, base)) return base;
  for (let n = 2; n < 1000; n += 1) {
    const candidate = `${base.slice(0, 58)}-${n}`;
    if (!byName(boxes, candidate)) return candidate;
  }
  return `${base.slice(0, 50)}-${randomBytes(4).toString('hex')}`;
}

/** Creates a local child sandbox branched from an existing local parent sandbox. */
export async function branch(parentRef, {
  name: requestedName = null,
  inheritWorkspace = true,
  inheritEnv = true,
  inheritAuth = false,
  parentTurnId = null,
} = {}) {
  const parentId = pickId(parentRef);
  const boxes = registry();
  const parent = boxes[parentId];
  const childName = requestedName ? sandboxName({ name: requestedName }, parent.root || parent.name) : defaultBranchName(parent.name, boxes);
  await ensureVm();
  const childId = `rtp-${randomBytes(16).toString('hex')}`;
  const token = randomBytes(32).toString('base64url');
  say(`Branching local sandbox ${childName} from ${parent.name} (${parentId})...`);
  const resRaw = projects(['branch', childId], {
    input: JSON.stringify({
      parent: parentId,
      workspace_mode: inheritWorkspace ? 'live' : 'empty',
      inherit_env: Boolean(inheritEnv),
      auth_mode: inheritAuth ? 'owner_session' : 'fresh',
      copy_sandbox_token: false,
      start: false,
    }),
  }).stdout;
  const info = JSON.parse(resRaw.trim().split('\n').at(-1) || '{}');
  const now = new Date().toISOString();
  try {
    save({
      ...registry(),
      [childId]: {
        name: childName,
        root: inheritWorkspace ? (parent.root ?? null) : null,
        token,
        created: now,
        parent_sandbox_id: parentId,
        parent_sandbox_name: parent.name,
        parent_turn_id: parentTurnId || null,
        branched_at: now,
        has_env: Boolean(info.has_env),
      },
    });
    projects(['start', childId]);
    projects(['enable-claude', childId], { input: readFileSync(HOOK) });
    projects(['set-token', childId], { input: token });
  } catch (err) {
    rollbackNewSandbox(childId);
    throw err;
  }
  await ensureBridge();
  const details = [inheritWorkspace ? 'workspace cloned' : 'empty workspace'];
  if (info.has_env) details.push('/opt/env cloned');
  details.push(inheritAuth ? 'Claude/Codex login copied (allowlisted files only)' : 'fresh /home/node');
  say(`\nLocal child sandbox ${childName} (${childId}) branched from ${parent.name} (${parentId}).`);
  say(`  ${details.join(' · ')}`);
  if (parentTurnId) say(`  parent turn: ${parentTurnId}`);
  say(`  Connect: raytrace connect ${childName}`);
  return {
    id: childId,
    name: childName,
    parent_sandbox_id: parentId,
    parent_sandbox_name: parent.name,
    parent_turn_id: parentTurnId || null,
    has_env: Boolean(info.has_env),
  };
}

/** This machine's local sandboxes with their state: running, stopped, or
 * missing (in the registry, gone from the VM). `vmRunning` says whether the
 * states were read from the VM; when it is not running, all are stopped. */
export function localSandboxes() {
  const boxes = registry();
  if (!Object.keys(boxes).length) return { vmRunning: false, sandboxes: [] };
  let running = false;
  try { running = vmStatus() === 'Running'; } catch { /* no Lima: nothing can be running */ }
  const states = running ? Object.fromEntries(JSON.parse(projects(['list']).stdout || '[]').map((box) => [box.id, box.status])) : {};
  const sandboxes = Object.entries(boxes).map(([id, { token, ...box }]) => ({
    id, ...box, status: running ? (states[id] === 'running' ? 'running' : states[id] ? 'stopped' : 'missing') : 'stopped',
  }));
  return { vmRunning: running, sandboxes };
}

export async function list() {
  const { vmRunning: running, sandboxes } = localSandboxes();
  if (!sandboxes.length) { say('No local sandboxes. Create one from a Git repository: raytrace sandbox create --local'); return; }
  for (const box of sandboxes) {
    const parentTag = box.parent_sandbox_id ? `  from:${box.parent_sandbox_name || box.parent_sandbox_id.slice(0, 12)}` : '';
    say(`${box.name.padEnd(20)}  ${box.status.padEnd(8)}  ${box.id}${parentTag}  (${formatAge(Date.now() - Date.parse(box.created))} old, local)`);
  }
  if (!running) say(`\nThe RayTrace VM is stopped; \`raytrace sandbox start <name>\` starts it.`);
}

/** Starts a sandbox and gives it this version's hook: the VM keeps the copy
 * the sandbox was created with, which a newer RayTrace has since changed. */
function startWithHook(id) {
  projects(['start', id]);
  projects(['enable-claude', id], { input: readFileSync(HOOK) });
}

/** The project's tracked files, for re-applying its policy on start. */
function projectFileList(root) {
  if (!root) return [];
  const listed = spawnSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], { maxBuffer: 256 * 1024 * 1024 });
  if (listed.status !== 0) return [];
  return [...new Set(listed.stdout.toString().split('\0').filter(Boolean))].sort();
}

export async function start(id) {
  id = pickId(id);
  await ensureVm();
  const box = registry()[id];
  // While it is still stopped: this is when a denied project file can be
  // made immutable. The core also applies the stored locks before it starts.
  await applyFilePolicy(id, box.root, projectFileList(box.root));
  startWithHook(id);
  await ensureBridge();
  say(`${box.name} running`);
}

/**
 * A path as the lists keep it, and as the VM will: from the project's root,
 * `/`-separated, with no `.` segments, repeated or trailing slashes. Paths the
 * VM would refuse (absolute, a `..` segment, NUL) are refused here, naming the flag.
 */
function listPath(path, flag) {
  const given = String(path).trim().replace(/\\/g, '/');
  const shown = `--${flag} ${String(path).trim().replace(/\0/g, '\\0')}`;
  if (given.includes('\0')) throw new Error(`${shown}: a path cannot contain a NUL character.`);
  if (given.startsWith('/') || given.split('/').includes('..')) {
    throw new Error(`${shown}: paths are from the project's root and cannot leave it.`);
  }
  const clean = posix.normalize(given).replace(/\/+$/, '');
  return clean === '.' ? '' : clean;
}

/**
 * The two lists after a change. A file is on one list at most: restricting a
 * reported file moves it, and the other way round. `clear` takes it off both.
 */
export function changedLists(current, { restrict = [], report = [], clear = [] } = {}) {
  const [toRestrict, toReport, toClear] = [['restrict', restrict], ['report', report], ['clear', clear]]
    .map(([flag, paths]) => paths.map((path) => listPath(path, flag)).filter(Boolean));
  const both = toRestrict.filter((path) => toReport.includes(path));
  if (both.length) throw new Error(`${both[0]} is given to both --restrict and --report; pick one.`);
  const gone = new Set([...toClear, ...toRestrict, ...toReport]);
  const keep = (list) => (list ?? []).filter((path) => !gone.has(path));
  const unique = (list) => [...new Set(list)].sort();
  return { restricted: unique([...keep(current.restricted), ...toRestrict]), watched: unique([...keep(current.watched), ...toReport]) };
}

/**
 * Shows or changes a local sandbox's two file lists.
 * Restrict: the agent's file tools are refused at once, and the file is locked
 * read-only for every program from the sandbox's next start.
 * Report: every read and change of the file is recorded as its own line.
 */
export async function files(ref, change = {}) {
  const id = pickId(ref);
  const changing = ['restrict', 'report', 'clear'].some((key) => change[key]?.length);
  // Refuse a bad path before the VM is started for it.
  if (changing) changedLists({}, change);
  await ensureVm();
  const { name } = registry()[id];
  const read = (args, options) => JSON.parse(projects(args, options).stdout);
  let lists = read(['guardrails', id]);
  if (changing) {
    const wanted = changedLists(lists, change);
    lists = read(['set-guardrails', id], { input: JSON.stringify(wanted) });
  }
  const show = (title, list, none) => say(`${title}\n${list.length ? list.map((path) => `  ${path}${lists.missing.includes(path) ? '   (no such file in the sandbox yet)' : ''}`).join('\n') : `  ${none}`}`);
  say(`${name}${changing ? ': lists updated' : ''}\n`);
  show('Restrict (the agent cannot change these):', lists.restricted, 'none');
  show('\nReport (every read and change is recorded):', lists.watched, 'none');
  const unlocked = lists.restricted.filter((path) => !lists.read_only.includes(path) && !lists.missing.includes(path));
  if (unlocked.length) {
    say(`\nNot locked yet: ${unlocked.join(', ')}\nThe agent's file tools are refused now. To lock ${unlocked.length === 1 ? 'it' : 'them'} against every program: raytrace sandbox stop ${name} && raytrace sandbox start ${name}`);
  }
  if (!changing) say(`\nChange them: raytrace sandbox files ${name} --restrict <path> | --report <path> | --clear <path>`);
}

export async function stop(id) {
  id = pickId(id);
  if (vmStatus() === 'Running') projects(['stop', id]);
  say(`${registry()[id].name} stopped; its files are kept`);
  await maybeStarPrompt();
}

const stamp = () => new Date().toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);

/** The sandbox's Claude Code session ids, from the bridge's transcript copies. */
function sessionIds(id) {
  const listed = (folder) => { try { return readdirSync(folder).filter((file) => file.endsWith('.jsonl')).map((file) => file.slice(0, -6)); } catch { return []; } };
  return [...listed(transcripts(id)), ...listed(earlierTranscripts(id))];
}

/**
 * What --delete-logs / --keep-logs ask for: true (delete), false (keep), or
 * null (neither, so ask). Both together is a contradiction, not a choice.
 */
export function logsChoice(flags) {
  if (flags['delete-logs'] && flags['keep-logs']) throw new Error('Pick one: --delete-logs or --keep-logs.');
  return flags['delete-logs'] ? true : flags['keep-logs'] ? false : null;
}

/**
 * Deletes a local sandbox, and asks about the logs captured in it: deleted
 * with it, or moved to ~/.raytrace/archive/<name>-<time>/ (the Claude Code
 * transcripts and the VM's command, file and network evidence), staying in
 * the dashboard. --delete-logs / --keep-logs answer without asking; without a
 * terminal and neither flag, the logs are kept.
 */
export async function destroy(ref, flags, { ask, interactive }) {
  let deleteLogs = logsChoice(flags);
  const id = pickId(ref);
  const box = registry()[id];
  if (!flags.yes) {
    if (!interactive()) throw new Error('Pass --yes to destroy without a prompt.');
    say(`This deletes local sandbox ${box.name}: its files, and any sign-in made inside it.`);
    if ((await ask('Type the sandbox name to confirm: ')) !== box.name) { say('Not destroyed.'); return; }
  }
  // A destroyed sandbox can no longer be uploaded, so this is the last chance:
  // asked once, default no, and a failed upload leaves the sandbox in place.
  if (!flags.yes && interactive()
    && /^y(es)?$/i.test((await ask('Upload its evidences to RayTrace cloud first? (yes/no) [no]: ')).trim())) {
    const { uploadLogs } = await import('./upload.mjs');
    await uploadLogs({ sandbox: id, yes: true });
  }
  if (deleteLogs === null) {
    deleteLogs = interactive()
      && /^y(es)?$/i.test((await ask('Also delete the logs captured in this sandbox? (yes/no) [no]: ')).trim());
  }

  await ensureVm();
  const inVmNow = JSON.parse(projects(['list']).stdout || '[]');
  const exists = inVmNow.some((item) => item.id === id);
  // Its Playground forks, which are sandboxes of their own in the VM.
  const forks = inVmNow.filter((item) => item.fork_of === id).map((item) => item.id);
  // Stopped first: stopping is recorded too, and must not land after the logs are dealt with.
  if (exists) projects(['stop', id]);
  if (deleteLogs) {
    // Its sessions are filed under its id; ones recorded before that, under their own.
    const { openEvidenceStore } = await import('../proxy/evidence-store.mjs');
    const store = openEvidenceStore(paths.database);
    try { store.forgetSessions([id, ...sessionIds(id)]); } finally { store.close(); }
    rmSync(transcripts(id), { recursive: true, force: true });
    rmSync(join(paths.home, 'sandboxes', id), { recursive: true, force: true });
  } else {
    const folder = join(ARCHIVE, `${box.name}-${stamp()}`);
    mkdirSync(folder, { recursive: true, mode: 0o700 });
    const { token, ...about } = box;
    writeFileSync(join(folder, 'sandbox.json'), `${JSON.stringify({ id, ...about, destroyed: new Date().toISOString() }, null, 2)}\n`);
    if (exists) writeFileSync(join(folder, 'runtime-evidence.jsonl'), projects(['evidence', id]).stdout);
    for (const from of [transcripts(id), earlierTranscripts(id)]) {
      if (existsSync(from)) { renameSync(from, join(folder, 'claude-code')); break; }
    }
    // Forks' transcripts are filed under their own ids; their recorded
    // commands are already in the dashboard, with the forks themselves.
    for (const fork of forks) {
      if (!existsSync(transcripts(fork))) continue;
      mkdirSync(join(folder, 'forks'), { recursive: true, mode: 0o700 });
      renameSync(transcripts(fork), join(folder, 'forks', fork));
    }
    rmSync(join(paths.home, 'sandboxes', id), { recursive: true, force: true });
    say(`Logs moved to ${folder}`);
    say('Its Claude Code sessions stay in your dashboard.');
  }
  // The VM's record of it goes either way: deleted, or by now in the archive.
  for (const fork of forks) {
    projects(['stop', fork], { check: false });
    projects(['delete', fork, '--confirm', fork, '--forget-evidence']);
  }
  if (deleteLogs) for (const fork of forks) rmSync(transcripts(fork), { recursive: true, force: true });
  if (exists) projects(['delete', id, '--confirm', id, '--forget-evidence']);
  const boxes = registry();
  delete boxes[id];
  save(boxes);
  say(`${box.name} destroyed${forks.length ? `, with its ${forks.length} Playground fork${forks.length === 1 ? '' : 's'}` : ''}${deleteLogs ? ', and its logs' : ''}.`);
  // The proxy keeps the Playground's forks in memory: one this CLI started is
  // restarted, so the forks just deleted are not listed any more.
  if (deleteLogs && forks.length && runningPid()) { await stopProxy(); await startProxy(); }
}

/** A terminal in the sandbox, through the VM; with `claude`, Claude Code
 * starts in it first. Leaving it keeps the sandbox running. */
/** The local dashboard's Prompts, only those that ran in this sandbox. */
export const promptsLink = (id) => `http://127.0.0.1:${portOf(readConfig())}/?box=${encodeURIComponent(id)}`;

export async function shell(id, { agent } = {}) {
  id = pickId(id);
  await ensureVm();
  startWithHook(id);
  await ensureBridge();
  const { name } = registry()[id];
  say(agent ? `Connected to ${name}, starting ${AGENTS[agent].name} without approval prompts (the sandbox is what contains it); when it exits you are in the sandbox's shell. The sandbox keeps running.`
    : `Connected to ${name}. Run an agent here (${Object.keys(AGENTS).join(', ')}); exit and relaunch with raytrace connect ${name} --<agent> to start one directly, with RayTrace routing and no approval prompts. The sandbox keeps running.`);
  say(`Its prompts, and only its: ${promptsLink(id)}`);
  say('Recorded commands, files and connections: raytrace open, then Sandbox evidence\n');
  projects(['shell', id, ...(agent ? ['--agent', agent] : [])], { inherit: true, check: false });
  say(`\nLeft ${name}. It is still running. Back in: raytrace connect ${name}   Stop it: raytrace sandbox stop ${name}`);
  await maybeStarPrompt();
}
