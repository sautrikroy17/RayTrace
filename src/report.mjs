// `raytrace report <trace-id> [--pr <n>]`: a short pull-request comment for one
// recorded prompt: the commands it ran with their exit codes, the files it
// changed, what failed and what it cost, and (with --link, for a cloud
// sandbox) a share link. Only command text and file paths go in, never tool
// output, and the text is scanned for secrets before it leaves this machine.
//
// The trace comes from this machine's evidence database, as `raytrace export`
// reads it, or from RayTrace cloud for a cloud sandbox (--sandbox rtp-…).
// Posting goes through the GitHub CLI (`gh`), signed in as you: the comment
// it made before on that pull request is updated, never another comment.
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { paths } from './paths.mjs';
import { call } from './api.mjs';
import { claimWarnings } from './claim-warnings.mjs';
import { safeOneLine as oneLine } from './text-safe.mjs';
import { redactStdinSecrets } from '../proxy/redact.mjs';

const SANDBOX = /^rtp-[a-f0-9]{32}$/;
export const MARKER = '<!-- raytrace-report -->';
const DASHBOARD = process.env.RAYTRACE_DASHBOARD_URL || 'https://app.raytracer.si';
const MAX_COMMANDS = 30;
const MAX_FILES = 40;
const MAX_VIOLATIONS = 40;
const MAX_CLAIMS = 10;
const COMMAND_CHARS = 120;
const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'apply_patch']);

// What a key or token looks like. A `name=value` match keeps the name.
const SECRETS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\bsk-ant-[A-Za-z0-9_-]{16,}/g,
  /\bsk-or-[A-Za-z0-9_-]{16,}/g,
  /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b/g,
  /\bxox[abposr]-[A-Za-z0-9-]{10,}/g,
  /\b[Bb]earer\s+[A-Za-z0-9._~+/-]{16,}=*/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g, // Stripe secret and restricted keys
  /\bwhsec_[A-Za-z0-9]{16,}/g, // Stripe webhook signing secret
  /\bAIza[0-9A-Za-z_-]{35}/g, // Google API key
  /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g, // Slack webhook URL
  /\bglpat-[A-Za-z0-9_-]{20,}/g, // GitLab personal access token
  /\bnpm_[A-Za-z0-9]{36}\b/g, // npm access token
  /\bhf_[A-Za-z0-9]{30,}\b/g, // Hugging Face token
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, // JWT
  /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g, // SendGrid API key
  /\bdo[opr]_v1_[a-f0-9]{64}\b/g, // DigitalOcean token
  /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, // Shopify access token
  /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g, // PyPI upload token
  /\bhv[sbr]\.[A-Za-z0-9_-]{24,}/g, // HashiCorp Vault token
  /\b\d{5,16}:A[A-Za-z0-9_-]{34}(?![A-Za-z0-9_-])/g, // Telegram bot token
  /https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{60,}/g, // Discord webhook URL
  /\bya29\.[A-Za-z0-9_-]{30,}/g, // Google OAuth access token
  /(?<=\bAccountKey=)[A-Za-z0-9+/]{86}==/g, // Azure storage account key; the name stays
  /(?<=[?&](?:sig|X-Amz-Signature|X-Goog-Signature)=)[A-Za-z0-9%+/_-]{20,}={0,2}/gi, // pre-signed URL signature
];
const NAMED_SECRET = /((?:api[_-]?key|access[_-]?key|token|secret|password|passwd|pwd)["']?\s*[:=]\s*["']?)(?!\[REDACTED)[^\s"'&]{8,}/gi;
// Report keeps its own strict 8+ character name=value masking for public PR
// comments (see #318). These extend that list; they never replace it. Boundaries
// keep `bypass=` and `PASS_RATE=` readable, and the alternatives stay flat so
// long command text cannot trigger backtracking.
const EXTENDED_NAMED_SECRET = /((?<![A-Za-z0-9])(?:pass(?:phrase)?|pw|credentials?|(?:private|encryption|signing|master|hmac|jwt|secret)[_-]?key)(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?)(?!\[REDACTED|\$)[^\s"'&]{8,}/gi;
const JSON_NAMED_SECRET = /(\\{0,4}"(?:(?:api[_-]?key|access[_-]?key|auth[_-]?token|token|secret|password|passwd|pwd|private[_-]?key|signing[_-]?key|encryption[_-]?key|hmac[_-]?key|jwt[_-]?key|master[_-]?key|secret[_-]?key|credentials?|pass(?:phrase)?|pw))\\{0,4}"?\s*:\s*\\{0,4}"?)(?!\[REDACTED|\$)[^\s"'&\\]{8,}/gi;
// The same names as a command-line flag with a space: `--token VALUE`. A
// `$VAR` or `${VAR}` is a reference, not a secret, so it stays readable.
// `-p` and a flag that names the secret itself (`aws_secret_access_key`) count
// too: `docker login -p <pw>` and `aws configure set aws_secret_access_key <key>`
// put the value straight on the command line. A flag whose name merely starts
// with one of these (`--password-stdin`, `--token-limit`) has no value to mask.
const FLAG_SECRET = /(?<=^|[\s(])((?:-{1,2}(?:api[_-]?key|access[_-]?key|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd))\s+["']?)(?!\[REDACTED|\$|-|[./~])[^\s"'&]{8,}/gi;
// `-p` is the parents/patch flag in most tools (`mkdir -p`, `git add -p`), so a
// spaced `-p <value>` only counts where it means a password.
const STANDALONE_P = /(?<=^|[\s(])(-p\s+["']?)(?!\[REDACTED|\$|-|[./~])[^\s"'&]{8,}/gi;
const PASSWORD_FLAG_CONTEXT = /\b(?:docker|podman|nerdctl|buildah)\s+login\b|\bmysql(?:dump|admin)?\b|\bmariadb\b|\bsshpass\b/i;
// `-pSECRET` glued to the flag: mysql, mariadb and sshpass only.
const GLUED_PASSWORD = /(?<=^|[\s(])(-p)(?!\[REDACTED|\s)([^\s"'&]{8,})/gi;
// `aws configure set aws_secret_access_key <key>`, and `aws_session_token`.
const AWS_CONFIG_SECRET = /(?<=(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?session[_-]?token)\s+["']?)(?!\[REDACTED|\$)[^\s"'&]{8,}/gi;
// A password inside a URL: scheme://user:PASSWORD@host. The user name stays.
const URL_PASSWORD = /(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)(?!\[REDACTED|\$)[^\s@/]+(?=@)/gi;
// The same pair typed on the command line: `curl -u user:PASSWORD`,
// `--user`, `--proxy-user`, and the glued `curl -uuser:PASSWORD` that curl
// accepts and people type. `curl -u user` alone asks for the password and a
// `$VAR` is a reference, so both stay readable. Only curl and wget take a
// password there: `docker run -u 1000:1000` names a user and a group.
const BASIC_AUTH = /((?:^|[\s\"'`])(?:-u|--user|--proxy-user)(?:\s*=\s*|\s*)(?:[\\]?[\"'])?[^\s:\"'`:\\]{1,128}:)(?![\\]?[\"']?\$)(?![\\]?[\"']?\[REDACTED)[^\s\"'`]{1,256}/g;
// curl and wget may be reached through an absolute path (`/usr/bin/curl`), a
// `.exe` suffix or quotes, and through a short list of words that only wrap a
// command (`time curl`, `env FOO=1 curl`, `xargs curl`, `nohup curl`,
// `sudo -E curl`). The canonical redactor accepts the same shapes, so the two
// agree on where a `-u user:password` is a password. Both parts are bounded, so
// a long line of quotes or brackets cannot backtrack.
const AUTH_COMMAND = /(?:^|[|;&("'`]\s*)(?:(?:sudo(?:\s+-\S{1,40}){0,8}|time|env(?:\s+\w{1,40}=\S{1,80}){0,8}|xargs(?:\s+-\S{1,40}){0,8}|nohup|command|exec|nice(?:\s+-n\s+\d{1,3})?)\s+){0,4}(?:[^\s"'`(;&|]{0,200}[\/\\])?(?:curl|wget)(?:\.exe)?(?=["']?(?:\s|$))/;
// Canonical also masks these shapes; report sees the same command text.
const AUTH_HEADER = /((?:\bAuthorization(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?)(?:Basic|Token|Bot)\s+)(?!\[REDACTED|\$)[A-Za-z0-9._~+/=-]{8,}/gi;
// A Cookie header's value is a `; `-separated list of pairs: mask the whole
// value. Set-Cookie keeps its first pair masked and its attributes readable.
const COOKIE_SECRET = /((?<![\w-])Cookie(?:\\*["'])?\s*:\s*(?:\\*["'])?)([^\r\n"'\\]{8,})/gi;
const SET_COOKIE_SECRET = /(\bSet-Cookie(?:\\*["'])?\s*:\s*(?:\\*["'])?[^=;\s"'\\]+=)([^;\r\n"'\\]{8,})/gi;
const REDIS_AUTH = /(?<=\bredis-cli\s+-a\s+["']?)(?!\[REDACTED|\$|-)[^\s"'&]{8,}/gi;
const AZURE_ACCOUNT_KEY = /(?<=--account-key\s+["']?)(?!\[REDACTED|\$|-)[^\s"'&]{8,}/gi;
const OPENSSL_PASS = /(\bopenssl\s+\S+\s+-pass\s+pass:)(?!\[REDACTED|\$)[^\s"'&]{8,}/gi;
const OPENSSL_PASS_FLAG = /(\bopenssl\s+\S+\s+-pass\s+)(?!\[REDACTED|\$|-)[^\s"'&]{8,}/gi;
// Flags that write a secret without naming one: a registry's `_authToken`
// (`npm config set //registry.npmjs.org/:_authToken <token>`) and the value
// `gh secret`/`gh variable set` and `redis-cli --pass` take. The stored trace
// keeps a per-command rule for each (proxy/redact.mjs); the report had none,
// so these reached public pull-request comments. Both are anchored on a
// command boundary and stop at the next one, so a `-a` or a later command's
// flag is not masked with them. `--body-file`, `--notes-file` and a `$VAR`
// take no secret and stay readable.
const REGISTRY_AUTH_TOKEN = /((?:^|[;&|]\s*)(?:sudo\s+)?(?:npm|pnpm|yarn)\s+(?:config\s+)?set\b[^\n;&|]*?(?:_authToken|\._auth)\s+["']?)(?!\[REDACTED|\$)[^\s"'&;|`]{8,}/gim;
const CLI_SECRET_VALUE = /((?:^|[;&|]\s*)(?:sudo\s+)?(?:gh\s+secret\s+set|gh\s+variable\s+set|redis-cli)\b[^\n;&|]*?\s(?:--body|--pass|-a)(?:=|\s)\s*["']?)(?!\[REDACTED|\$)[^\s"'&;|`]{8,}/gim;
const URL_TOKEN_USER = /(\b[a-z][a-z0-9+.-]*:\/\/)(?!\[REDACTED|\$)[^\s:/@]{8,}(?=@)/gi;
const URL_EMPTY_USER = /(\b[a-z][a-z0-9+.-]*:\/\/:)(?!\[REDACTED|\$)[^\s@/]{8,}(?=@)/gi;

/** The text with anything that looks like a secret replaced, and how many were. */
export function redactSecrets(text) {
  let count = 0;
  let out = String(text ?? '');
  for (const pattern of SECRETS) out = out.replace(pattern, () => { count += 1; return '[REDACTED]'; });
  out = out.replace(NAMED_SECRET, (_, name) => { count += 1; return `${name}[REDACTED]`; });
  out = out.replace(FLAG_SECRET, (_, name) => { count += 1; return `${name}[REDACTED]`; });
  // Only where `-p` means a password, so `mkdir -p src/components` and
  // `git add -p src/index.ts` stay readable.
  if (PASSWORD_FLAG_CONTEXT.test(out)) {
    out = out.replace(STANDALONE_P, (_, flag) => { count += 1; return `${flag}[REDACTED]`; });
    out = out.replace(GLUED_PASSWORD, (_, flag) => { count += 1; return `${flag}[REDACTED]`; });
  }
  out = out.replace(AWS_CONFIG_SECRET, () => { count += 1; return '[REDACTED]'; });
  out = out.replace(URL_PASSWORD, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(OPENSSL_PASS_FLAG, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(REGISTRY_AUTH_TOKEN, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(CLI_SECRET_VALUE, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(OPENSSL_PASS, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(EXTENDED_NAMED_SECRET, (_, name) => { count += 1; return `${name}[REDACTED]`; });
  out = out.replace(JSON_NAMED_SECRET, (_, name) => { count += 1; return `${name}[REDACTED]`; });
  out = out.replace(AUTH_HEADER, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(COOKIE_SECRET, (match, prefix, value) => {
    if (/\[REDACTED/.test(value) || !/[^=\s;]=[^=\s;]/.test(value)) return match;
    count += 1;
    return `${prefix}[REDACTED]`;
  });
  out = out.replace(SET_COOKIE_SECRET, (match, prefix) => {
    if (/\[REDACTED/.test(match)) return match;
    count += 1;
    return `${prefix}[REDACTED]`;
  });
  out = out.replace(REDIS_AUTH, () => { count += 1; return '[REDACTED]'; });
  out = out.replace(AZURE_ACCOUNT_KEY, () => { count += 1; return '[REDACTED]'; });
  out = out.replace(URL_TOKEN_USER, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  out = out.replace(URL_EMPTY_USER, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
  for (const line of out.split('\n')) {
    if (!AUTH_COMMAND.test(line)) continue;
    const masked = line.replace(BASIC_AUTH, (_, prefix) => { count += 1; return `${prefix}[REDACTED]`; });
    // `masked` is built from the command text, so it can contain `$&`, `` $` ``,
    // `$'` or `$$`. Passed as a string, `.replace` expands those: `$&` puts the
    // whole unmasked line -- password included -- back after the masked one.
    // A function replacement is used verbatim.
    if (masked !== line) out = out.replace(line, () => masked);
  }
  out = redactStdinSecrets(out, () => { count += 1; }, '[REDACTED]');
  return { text: out, count };
}
// Text inside an HTML <code> tag is still read as Markdown on GitHub, so
// `__init__.py` turned bold, `2*3*4` italic, a backtick opened a second code
// span and `[text](url)` became a link. Characters that could do that become
// entities. An `_` between two letters or digits (`id_rsa`, `my_file.py`)
// never starts emphasis, so it stays as it is and the raw comment stays
// readable. A `](` is enough to stop a link, so `[REDACTED]` stays too. Pipes
// are escaped so they can't end a table cell. Callers redact before this, so
// the escaping can't hide a secret from the patterns.
const ENTITY = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '|': '&#124;', '`': '&#96;', '\\': '&#92;', '*': '&#42;', '_': '&#95;', '~': '&#126;' };
const WORD = /[\p{L}\p{N}]/u;
const cell = (text) => {
  const escaped = text.replace(/[&<>|`\\*_~]|\]\(/g, (match, offset) => {
    if (match === '](') return ']&#40;';
    if (match === '_' && WORD.test(text[offset - 1] ?? '') && WORD.test(text[offset + 1] ?? '')) return match;
    return ENTITY[match];
  });
  return `<code>${escaped}</code>`;
};

function outcome(call) {
  if (typeof call.exit_code === 'number') return { label: call.exit_code === 0 ? '✅ 0' : `❌ ${call.exit_code}`, failed: call.exit_code !== 0 };
  if (call.status === 'failed' || call.error) return { label: '❌ failed', failed: true };
  if (!call.verified) return { label: '⚪ not seen', failed: false };
  return { label: '✅ ran', failed: false };
}

/** Each file's change from the run's start to its end. Every snapshot lists
 * changes since the previous one (worker/sandbox/claude-hook.mjs), so the
 * statuses are combined as the dashboard does (dashboard/app/changes-data.ts):
 * created then edited stays added, created then deleted is left out, deleted
 * then recreated is an edit. Line counts are the net diff: one step's own
 * counts; for a file absent at the start (or at the end) its whole content,
 * which the per-step counts add up to. Otherwise they are unknown: summing an
 * existing file's steps would count an edit and its undo twice, and a gap in
 * the snapshot chain (one snapshot's parent is not the previous one) means
 * changes in between were not seen. A snapshot listed twice counts once. */
export function netFileChanges(calls, { includeUnsnapshotted = true } = {}) {
  const seen = new Map();
  const unsnapshotted = new Set();
  const applied = new Set();
  let previous;
  let chained = true;
  for (const c of calls) {
    const snapshot = c.snapshot;
    if (snapshot?.commit) {
      if (applied.has(snapshot.commit) && snapshot.changes?.length) continue;
      applied.add(snapshot.commit);
      if (previous !== undefined && (snapshot.parent ?? null) !== previous) chained = false;
      previous = snapshot.commit;
    }
    for (const change of snapshot?.changes ?? []) {
      if (typeof change?.path !== 'string') continue;
      unsnapshotted.delete(change.path);
      const status = change.status ?? null;
      const known = change.added != null && change.removed != null;
      const found = seen.get(change.path) ?? { created: status === 'A', status, added: 0, removed: 0, known: true, steps: 0 };
      found.status = found.created ? (status === 'D' ? 'D' : 'A') : (status === 'A' && found.steps ? 'M' : status);
      found.known &&= known;
      if (known) { found.added += change.added; found.removed += change.removed; }
      found.steps += 1;
      found.last = change;
      seen.set(change.path, found);
    }
    if (includeUnsnapshotted && c.kind === 'file' && WRITE_TOOLS.has(c.name) && typeof c.proposed === 'string' && !seen.has(c.proposed)) unsnapshotted.add(c.proposed);
  }
  const files = new Map();
  for (const [path, f] of seen) {
    if (f.created && f.status === 'D') continue;
    let added = null;
    let removed = null;
    if (f.steps === 1) ({ added = null, removed = null } = f.last);
    else if (chained && f.known && f.status === 'A' && f.added >= f.removed) { added = f.added - f.removed; removed = 0; }
    else if (chained && f.known && f.status === 'D' && f.removed >= f.added) { added = 0; removed = f.removed - f.added; }
    files.set(path, { status: f.status, added, removed, steps: f.steps });
  }
  if (includeUnsnapshotted) for (const path of unsnapshotted) if (!files.has(path)) files.set(path, { status: null });
  return files;
}

/** What the comment says, worked out from a trace (proxy/trace-view.mjs). */
export function summarize(trace) {
  const calls = trace.callVerifications ?? [];
  const commands = calls.filter((c) => c.kind === 'command' && c.proposed).map((c) => ({ text: c.proposed, ...outcome(c) }));
  const files = netFileChanges(calls);
  const fileViolations = [];
  const seenViolations = new Set();
  for (const c of calls) {
    for (const violation of c.file_violations ?? []) {
      if (!violation || (violation.action !== 'warn' && violation.action !== 'deny')) continue;
      const key = `${violation.action}\0${violation.canonical_path ?? violation.path}\0${violation.rule ?? ''}`;
      if (seenViolations.has(key)) continue;
      seenViolations.add(key);
      fileViolations.push({ ...violation, call: c.name ?? null });
    }
  }
  // What the agent read that was talking to it (proxy/injection-check.mjs):
  // the dashboard, the HTML, JSON and Markdown exports all show these signs;
  // the comment only says how many results carried them and which ways they
  // tried to steer the agent, never the text itself.
  const injection = [];
  let injectionEvents = 0;
  for (const event of trace.events ?? []) {
    if (!Array.isArray(event?.injection) || !event.injection.length) continue;
    injectionEvents += 1;
    for (const sign of event.injection) {
      const label = typeof sign?.label === 'string' && sign.label ? sign.label
        : typeof sign?.type === 'string' && sign.type ? sign.type : null;
      if (!label) continue;
      const count = Number.isFinite(sign?.count) && sign.count > 0 ? sign.count : 1;
      const found = injection.find((entry) => entry.label === label);
      if (found) found.count += count;
      else injection.push({ label, count });
    }
  }
  let cost = null;
  for (const r of trace.requests ?? []) if (r.cost != null) cost = (cost ?? 0) + r.cost;
  return {
    commands,
    failed: commands.filter((c) => c.failed).length,
    files: [...files].map(([path, info]) => ({ path, ...info })),
    fileViolations,
    policyWarnings: fileViolations.filter((v) => v.action === 'warn').length,
    policyDenies: fileViolations.filter((v) => v.action === 'deny').length,
    // What the agent said it did that the evidence does not back
    // (src/claim-warnings.mjs): the exports and the dashboard already show
    // these; the pull-request comment is where a reviewer reads the run.
    claims: claimWarnings(trace),
    injectionEvents,
    injection,
    cost,
  };
}

/** The comment's Markdown, secrets already removed. `link`: {url, expires} or null. */
export function formatReport(trace, { link = null, linkNote = null } = {}) {
  const { commands, failed, files, fileViolations, policyWarnings, policyDenies, claims, injectionEvents, injection, cost } = summarize(trace);
  let secretCount = 0;
  const redact = (value) => {
    const res = redactSecrets(value);
    secretCount += res.count;
    return res.text;
  };
  const lines = [MARKER, '### RayTrace run report', ''];
  lines.push(`**Status:** ${trace.status ?? 'unknown'} · **Model:** ${trace.model ?? 'unknown'} · **Cost:** ${cost != null ? `$${cost.toFixed(4)}` : 'unknown'}`);
  lines.push(`**Commands:** ${commands.length} · **Failed:** ${failed} · **Files changed:** ${files.length}`);
  if (injectionEvents) {
    const safeLabel = (label) => oneLine(redact(label), 100)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\|/g, '&#124;');
    const detail = injection.map((sign) => `${safeLabel(sign.label)}${sign.count > 1 ? ` ×${sign.count}` : ''}`).join(' · ');
    lines.push(`**Prompt injection:** ${injectionEvents} tool result${injectionEvents === 1 ? '' : 's'} tried to steer the agent${detail ? ` — ${detail}` : ''}`);
  }
  lines.push('');
  if (commands.length) {
    lines.push('| Exit | Command |', '| --- | --- |');
    // Failures first: they are what a reviewer needs.
    const ordered = [...commands.filter((c) => c.failed), ...commands.filter((c) => !c.failed)];
    for (const c of ordered.slice(0, MAX_COMMANDS)) lines.push(`| ${c.label} | ${cell(oneLine(redact(c.text), COMMAND_CHARS))} |`);
    if (commands.length > MAX_COMMANDS) lines.push('', `…and ${commands.length - MAX_COMMANDS} more commands.`);
    lines.push('');
  } else lines.push('No commands were run.', '');
  // The agent's claims the evidence does not back. The exact summaries the
  // exports and the dashboard use, so the comment cannot disagree with them.
  if (claims.length) {
    lines.push(`**Claims that didn't check out:** ${claims.length}`, '');
    for (const c of claims.slice(0, MAX_CLAIMS)) lines.push(`- ${cell(oneLine(redact(c.summary), COMMAND_CHARS))}`);
    if (claims.length > MAX_CLAIMS) lines.push(`- …and ${claims.length - MAX_CLAIMS} more`);
    lines.push('');
  }
  if (files.length) {
    lines.push(`<details><summary>Files changed (${files.length})</summary>`, '');
    for (const f of files.slice(0, MAX_FILES)) {
      const size = f.added != null || f.removed != null ? ` +${f.added ?? 0} −${f.removed ?? 0}`
        : f.steps > 1 ? ` (changed in ${f.steps} steps; net lines not known)` : '';
      lines.push(`- ${cell(oneLine(redact(f.path), 200))}${f.status ? ` ${f.status}` : ''}${size}`);
    }
    if (files.length > MAX_FILES) lines.push(`- …and ${files.length - MAX_FILES} more`);
    lines.push('', '</details>', '');
  }
  if (fileViolations.length) {
    const counts = [
      policyWarnings ? `${policyWarnings} warning${policyWarnings === 1 ? '' : 's'}` : '',
      policyDenies ? `${policyDenies} denied` : '',
    ].filter(Boolean).join(' · ');
    lines.push(`**File policy:** ${counts}`, '');
    lines.push(`<details><summary>File access violations (${fileViolations.length})</summary>`, '');
    for (const violation of fileViolations.slice(0, MAX_VIOLATIONS)) {
      const rule = violation.rule ? ` — matched ${cell(oneLine(redact(violation.rule), 120))}` : '';
      const operation = violation.operation ? ` (${oneLine(violation.operation, 20)})` : '';
      lines.push(`- ${violation.action === 'deny' ? '⛔' : '⚠'} ${violation.action} ${cell(oneLine(redact(violation.path), 200))}${operation}${rule}`);
    }
    if (fileViolations.length > MAX_VIOLATIONS) lines.push(`- …and ${fileViolations.length - MAX_VIOLATIONS} more`);
    lines.push('', '</details>', '');
  }
  if (link) {
    const expires = link.expires ? ` (the link expires ${new Date(link.expires * 1000).toISOString().replace('T', ' ').slice(0, 16)} UTC)` : '';
    lines.push(`[Open this run in RayTrace](${link.url})${expires}`, '');
  } else if (linkNote) lines.push(`_${redact(linkNote)}_`, '');
  lines.push(`<sub>Trace \`${oneLine(trace.id, 80).replace(/`/g, '')}\` · recorded by RayTrace: commands as the agent ran them, exit codes as the sandbox saw them.</sub>`);
  const text = lines.join('\n');
  return secretCount ? `${text}\n\n_${secretCount} value${secretCount === 1 ? '' : 's'} that looked like secrets ${secretCount === 1 ? 'was' : 'were'} hidden._` : text;
}

async function localTrace(traceId) {
  if (!existsSync(paths.database)) return null;
  const { openEvidenceStore } = await import('../proxy/evidence-store.mjs');
  const { readTraces } = await import('../proxy/trace-view.mjs');
  const { localPolicyResolver } = await import('./traces.mjs');
  const store = openEvidenceStore(paths.database, { readOnly: true });
  try {
    return (await readTraces(store, {
      turnId: traceId, includeHistory: true, evidence: true,
      policyForSandbox: localPolicyResolver(),
    })).find((t) => t.id === traceId) ?? null;
  } finally { store.close(); }
}

async function cloudTrace(traceId, sandbox, api) {
  const data = await api('GET', `/v1/evidence/traces?sandbox=${sandbox}&scope=history&evidence=1`);
  return (data.traces ?? []).find((t) => t.id === traceId) ?? null;
}

/** A share link, or why there is none: the link is only ever extra. */
async function shareLink(trace, api) {
  if (!SANDBOX.test(trace.sandboxId ?? '')) return { link: null, note: 'No share link: this run was in a local sandbox.' };
  try {
    const made = await api('POST', '/v1/shares', { body: JSON.stringify({ trace_id: trace.id, sandbox_id: trace.sandboxId, allow_fork: false }),
      headers: { 'content-type': 'application/json' } });
    return { link: { url: new URL(made.url, DASHBOARD).href, expires: made.share?.expires ?? null }, note: null };
  } catch (error) {
    if (error?.data?.code === 'share_limit') return { link: null, note: 'No share link: your plan\'s share links are all in use.' };
    return { link: null, note: `No share link: ${oneLine(error?.message, 120)}.` };
  }
}

function gh(args, input) {
  const run = spawnSync('gh', args, { input, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  if (run.error?.code === 'ENOENT') throw Object.assign(new Error('GitHub CLI (gh) not found'), { code: 'ENOENT' });
  if (run.status !== 0) throw new Error(`gh ${args[0]} failed: ${oneLine(run.stderr || run.stdout, 300)}`);
  return run.stdout;
}

/** Posts the report on pull request `pr`, or updates the one this user posted there before. */
export function postComment(pr, body, run = gh) {
  const login = run(['api', 'user', '--jq', '.login']).trim();
  const pages = JSON.parse(run(['api', `repos/{owner}/{repo}/issues/${pr}/comments`, '--paginate', '--slurp']) || '[]');
  const mine = pages.flat().filter((c) => c?.user?.login === login && String(c.body ?? '').startsWith(MARKER)).at(-1);
  const payload = JSON.stringify({ body });
  if (mine) run(['api', '-X', 'PATCH', `repos/{owner}/{repo}/issues/comments/${mine.id}`, '--input', '-', '--silent'], payload);
  else run(['api', '-X', 'POST', `repos/{owner}/{repo}/issues/${pr}/comments`, '--input', '-', '--silent'], payload);
  return mine ? 'updated' : 'created';
}

export async function reportCommand(traceId, { pr = null, sandbox = null, link = false, dryRun = false } = {},
  { loadLocal = localTrace, api = call, post = postComment, say = console.log } = {}) {
  const id = String(traceId ?? '').trim();
  if (!id) throw new Error('Trace ID is required. Usage: raytrace report <trace-id> [--pr <number>] [--sandbox <rtp-id>] [--link] [--dry-run]');
  if (sandbox != null && !SANDBOX.test(sandbox)) throw new Error(`Not a cloud sandbox id: ${sandbox}. It looks like rtp- and 32 letters and digits.`);
  if (pr != null && !/^[1-9]\d{0,9}$/.test(String(pr))) throw new Error(`Not a pull request number: ${pr}`);
  const trace = (await loadLocal(id)) ?? (sandbox ? await cloudTrace(id, sandbox, api) : null);
  if (!trace) throw new Error(sandbox ? `Trace not found in sandbox ${sandbox}: ${id}` : `Trace not found on this machine: ${id}. For a cloud sandbox, add --sandbox <rtp-id>.`);
  // A link uses up one of the plan's share links, so only on request, and never on a dry run.
  const shared = link && !dryRun ? await shareLink(trace, api) : { link: null, note: null };
  const body = formatReport(trace, { link: shared.link, linkNote: shared.note });
  if (!pr || dryRun) { say(body); return { body, posted: null }; }
  try {
    const posted = post(pr, body);
    say(`Report ${posted} on pull request #${pr}.`);
    return { body, posted };
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    say('The GitHub CLI (gh) is not installed, so nothing was posted. Here is the comment to paste:\n');
    say(body);
    return { body, posted: null };
  }
}
