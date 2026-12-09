/**
 * Enforcement half of the file access policy (#177), built on the matcher in
 * ./file-policy.mjs. This module never decides on its own: every path it hands
 * to a sandbox has been run through `evaluateFileAccess()`, so rule order is
 * the matcher's: an `allow` above a `deny` wins, and a `deny` above an `allow`
 * cannot be undone by a later rule.
 *
 * The result is plain data the sandbox understands:
 *   - `denied`: paths where every operation is denied. The Claude Code hook
 *     refuses the file tools (reads included) and the host locks the workspace
 *     files.
 *   - `deniedOperations`: paths denied for some operations only. The hook
 *     refuses the matching operation and nothing is locked.
 *   - `excludedFiles`: workspace files that must not be packed.
 *
 * Paths are either relative to the project (`secrets/prod.env`) or absolute in
 * the sandbox (`/home/node/.ssh`). Absolute entries exist to cover the home
 * directory, which is not part of the project.
 */
import { isAbsolute, relative, resolve, sep } from 'node:path';

import {
  SANDBOX_HOME_PATH,
  SANDBOX_WORKSPACE_PATH,
  canonicalizePath,
  evaluateFileAccess,
  loadFilePolicy,
} from './file-policy.mjs';

/** Where a local sandbox's home volume is mounted; `~/.ssh/**` resolves here. */
export const SANDBOX_HOME = SANDBOX_HOME_PATH;
/** The sandbox's project mount; `/workspace/...` rules stay lexical too. */
export const SANDBOX_WORKSPACE = SANDBOX_WORKSPACE_PATH;

/** Every operation the matcher understands; a deny for all of them is a lock. */
export const ENFORCED_OPERATIONS = Object.freeze(['access', 'read', 'write', 'delete', 'execute']);

const GLOB = /[*?[\]{}]/;

const toPosix = (value) => String(value ?? '').replace(/\\/g, '/');

/** Whether `target` is `root` or below it, by path segment. */
function inside(root, target) {
  if (!root || !target) return false;
  if (target === root) return true;
  return target.startsWith(root.endsWith(sep) ? root : `${root}${sep}`);
}

/** The literal part of a pattern, or null when it needs a glob engine to name
 * a directory. `~/.ssh/**` yields `~/.ssh`; a segment glob such as an env-file
 * pattern yields null and is enforced file by file instead. */
export function literalPatternBase(pattern) {
  const raw = toPosix(pattern).replace(/\/+$/, '');
  const base = raw.endsWith('/**') ? raw.slice(0, -3) : raw.endsWith('/*') ? raw.slice(0, -2) : raw;
  return base && !GLOB.test(base) ? base : null;
}

/** A literal pattern as a workspace-relative path or an absolute sandbox path. */
function literalPathFor(base, options) {
  const { workspaceRoot, homeDir } = options;
  const canonicalRoot = canonicalizePath(workspaceRoot, options);
  const canonical = canonicalizePath(base, { ...options, workspaceRoot: canonicalRoot });
  if (!canonical) return null;
  if (inside(canonicalRoot, canonical)) {
    const rel = toPosix(relative(canonicalRoot, canonical));
    return { workspaceRelative: rel === '' ? '.' : rel, absolute: null };
  }
  // The hook and the guardrail validator know the project and the sandbox
  // home; a rule about some other absolute path (`/etc/**`) is reported by the
  // matcher but cannot be enforced from inside these two places. The sandbox
  // roots are virtual: they stay `/home/node` and `/workspace` even on macOS,
  // where resolving `/home` through the host would rewrite it.
  const sandboxHome = canonicalizePath(homeDir || SANDBOX_HOME, { ...options, workspaceRoot: canonicalRoot });
  if (sandboxHome && inside(sandboxHome, canonical)) return { absolute: canonical, workspaceRelative: null };
  if (inside(SANDBOX_WORKSPACE, canonical)) return { absolute: canonical, workspaceRelative: null };
  return null;
}

/** The decision for one path, per operation. */
function decisionsFor(policy, candidate, options) {
  const decisions = ENFORCED_OPERATIONS.map((operation) => ({
    operation,
    action: evaluateFileAccess(policy, candidate, { ...options, operation }).action,
  }));
  return {
    allDenied: decisions.every((entry) => entry.action === 'deny'),
    deniedOperations: decisions.filter((entry) => entry.action === 'deny').map((entry) => entry.operation),
  };
}

function pathKey(scope, path) {
  return `${scope}:${path}`;
}

/**
 * The literal `allow` rules that carve an exception out of a blanket deny.
 * `allow` rules with a glob are left to the file-by-file pass, where the
 * matcher sees them exactly.
 */
function exceptionsFor(policy, prefix, options) {
  const found = [];
  const seen = new Set();
  const add = (rule) => {
    if (rule.action !== 'allow') return;
    const base = literalPatternBase(rule.pattern);
    if (!base) return;
    const path = literalPathFor(base, options);
    if (!path) return;
    const absolute = path.absolute ?? resolve(options.workspaceRoot, path.workspaceRelative);
    const within = prefix.workspaceRelative
      ? withinWorkspacePrefix(prefix.workspaceRelative, path.workspaceRelative)
      : inside(prefix.absolute, absolute);
    if (!within) return;
    const directory = /\/\*{1,2}$/.test(toPosix(rule.pattern).replace(/\/+$/, ''));
    const probe = directory ? `${absolute}/.raytrace-policy-probe` : absolute;
    // Blanket exceptions whitelist every hook/guardrail operation, so skip partial-op allows.
    if (ENFORCED_OPERATIONS.some((operation) => evaluateFileAccess(policy, probe, { ...options, operation }).action !== 'allow')) return;
    const key = pathKey(prefix.workspaceRelative ? 'workspace' : 'absolute', path.workspaceRelative ?? path.absolute);
    if (seen.has(key)) return;
    seen.add(key);
    found.push(path);
  };
  for (const rule of policy.rules ?? []) add(rule);
  return found;
}

function withinWorkspacePrefix(prefix, candidate) {
  if (candidate === null) return false;
  return candidate === prefix || candidate.startsWith(`${prefix}/`);
}

/**
 * Everything a local sandbox needs to enforce `policy`.
 *
 * `files` are the project's files as `git ls-files` listed them (relative,
 * `/`-separated). `workspaceRoot` is the project on this machine and `homeDir`
 * is the sandbox's home (`/home/node`), so `~/.ssh/**` lands on the right
 * directory without depending on the host's own home.
 */
export function planFilePolicyEnforcement({
  policy,
  workspaceRoot,
  homeDir,
  files = [],
} = {}) {
  if (!policy) return { denied: [], deniedOperations: [], excludedFiles: [], lockFiles: [], outsideDenied: false };
  if (!workspaceRoot) throw new Error('planFilePolicyEnforcement needs a workspaceRoot');
  // This plan is always for a sandbox: `~` is the sandbox home, not this
  // machine's, and the sandbox roots are canonicalized without host realpath.
  const sandboxHome = homeDir ?? SANDBOX_HOME;
  const options = {
    workspaceRoot,
    homeDir: sandboxHome,
    virtualRoots: [sandboxHome, SANDBOX_WORKSPACE],
  };

  const prefixes = [];
  const collect = (rule) => {
    if (rule.action !== 'deny') return;
    const base = literalPatternBase(rule.pattern);
    if (!base) return;
    const path = literalPathFor(base, options);
    if (!path) return;
    const directory = /\/\*{1,2}$/.test(toPosix(rule.pattern).replace(/\/+$/, ''));
    const candidate = path.absolute ?? resolve(workspaceRoot, path.workspaceRelative);
    // A directory pattern (`secrets/**`) does not match the directory itself,
    // so the decision is taken for a child the rule is certain to cover.
    const probe = directory ? `${candidate}/.raytrace-policy-probe` : candidate;
    const decision = decisionsFor(policy, probe, options);
    if (!decision.allDenied && !decision.deniedOperations.length) return;
    const duplicate = prefixes.some((prefix) => prefix.workspaceRelative === path.workspaceRelative
      && prefix.absolute === path.absolute);
    if (duplicate) return;
    prefixes.push({ ...path, decision, exceptions: exceptionsFor(policy, path, options) });
  };
  for (const rule of policy.rules ?? []) collect(rule);
  if (policy.useDefaults !== false) for (const rule of policy.defaults ?? []) collect(rule);

  const denied = new Map();
  const deniedOperations = new Map();

  const coveringPrefix = (file) => prefixes.find((prefix) => {
    if (prefix.workspaceRelative) {
      return prefix.workspaceRelative === '.' || file === prefix.workspaceRelative
        || file.startsWith(`${prefix.workspaceRelative}/`);
    }
    return inside(prefix.absolute, resolve(workspaceRoot, file));
  });
  const exceptionCovers = (prefix, file) => (prefix.exceptions ?? []).some((entry) => entry.workspaceRelative
    && (entry.workspaceRelative === '.' || file === entry.workspaceRelative
      || file.startsWith(`${entry.workspaceRelative}/`)));

  const lockFiles = [];
  for (const file of files) {
    const prefix = coveringPrefix(file);
    if (prefix) {
      // The prefix entry covers it; a project file under it is still locked
      // read-only, unless the matcher's exception allows it.
      if (prefix.decision.allDenied && !exceptionCovers(prefix, file)) lockFiles.push(file);
      continue;
    }
    const absolute = resolve(workspaceRoot, file);
    const decision = decisionsFor(policy, absolute, options);
    if (!decision.allDenied && !decision.deniedOperations.length) continue;
    const key = pathKey('workspace', file);
    if (decision.allDenied) {
      denied.set(key, { path: file, scope: 'workspace', operations: null, source: 'file' });
      lockFiles.push(file);
    } else deniedOperations.set(key, { path: file, scope: 'workspace', operations: decision.deniedOperations, source: 'file' });
  }

  for (const prefix of prefixes) {
    const scope = prefix.workspaceRelative ? 'workspace' : 'absolute';
    const path = prefix.workspaceRelative ?? prefix.absolute;
    const target = prefix.decision.allDenied ? denied : deniedOperations;
    target.set(pathKey(scope, path), {
      path, scope, operations: prefix.decision.allDenied ? null : prefix.decision.deniedOperations,
      source: 'rule', exceptions: prefix.exceptions,
    });
  }

  const deniedList = [...denied.values()];
  const allowedEntries = [...deniedList, ...deniedOperations.values()]
    .flatMap((entry) => entry.exceptions ?? [])
    .filter((entry) => entry.workspaceRelative);
  const allowedUnder = (file) => allowedEntries.some((entry) => file === entry.workspaceRelative
    || file.startsWith(`${entry.workspaceRelative}/`));
  const excludedFiles = files.filter((file) => !allowedUnder(file) && deniedList.some((entry) => {
    if (entry.scope === 'workspace') return entry.path === '.' || file === entry.path || file.startsWith(`${entry.path}/`);
    return inside(entry.path, resolve(workspaceRoot, file));
  }));

  return {
    denied: deniedList,
    deniedOperations: [...deniedOperations.values()],
    excludedFiles: [...new Set(excludedFiles)],
    lockFiles: [...new Set(lockFiles)],
    outsideDenied: policy.outsideWorkspaceAction === 'deny',
  };
}

/** The guardrails payload `set-guardrails` takes: path strings for the hook,
 * plus the workspace files that must be locked and left out of a pack. */
export function guardrailsForPlan(plan) {
  const allowed = [];
  for (const entry of [...plan.denied, ...plan.deniedOperations]) {
    for (const exception of entry.exceptions ?? []) {
      const value = exception.workspaceRelative ?? exception.absolute;
      if (value && !allowed.includes(value)) allowed.push(value);
    }
  }
  return {
    denied: plan.denied.map((entry) => entry.path),
    deniedOperations: plan.deniedOperations.map((entry) => ({ path: entry.path, operations: entry.operations })),
    // Directory denies are expanded here, once: a prefix such as `secrets` is
    // not a regular file, and the host can lock only the files under it.
    lockFiles: [...new Set(plan.lockFiles ?? [])],
    allowed,
    denyOutsideWorkspace: plan.outsideDenied === true,
  };
}

/** Whether a candidate path is covered by a deny entry, for tests and for the
 * pack filter. `scope` is `workspace` for project-relative entries. */
export function coveredByDenyEntry(entry, candidate, { workspaceRoot } = {}) {
  if (entry.scope === 'workspace') {
    if (isAbsolute(candidate)) {
      if (!workspaceRoot) return false;
      const rel = toPosix(relative(workspaceRoot, resolve(candidate)));
      if (rel === '..' || rel.startsWith('../')) return false;
      return entry.path === '.' || rel === entry.path || rel.startsWith(`${entry.path}/`);
    }
    return entry.path === '.' || candidate === entry.path || candidate.startsWith(`${entry.path}/`);
  }
  return inside(entry.path, candidate);
}

/** Loads a project's policy and turns it into pack and guardrail data in one
 * step. `files` are the project's files; only files inside the project matter
 * for the pack, while absolute rules (`~/.ssh/**`) become sandbox entries. */
export function filePolicyForProject({ projectRoot, files = [], homeDir = SANDBOX_HOME } = {}) {
  const policy = loadFilePolicy({ projectRoot });
  const plan = planFilePolicyEnforcement({ policy, workspaceRoot: projectRoot, homeDir, files });
  return { policy, plan, guardrails: guardrailsForPlan(plan) };
}

/** Removes the files a deny rule covers from a pack list, and returns the
 * remaining list with the files it dropped. */
export function applyPolicyToFiles({ projectRoot, files, homeDir = SANDBOX_HOME } = {}) {
  const prepared = filePolicyForProject({ projectRoot, files, homeDir });
  const excluded = new Set(prepared.plan.excludedFiles);
  return { ...prepared, files: files.filter((file) => !excluded.has(file)), excluded: [...excluded] };
}
