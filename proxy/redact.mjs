/**
 * Masks secrets in recorded text before it is stored or exported (#175).
 *
 * Traces carry whatever the agent saw and said: API keys pasted into prompts,
 * tokens a command printed, Authorization headers, values read from .env
 * files. This module finds them and replaces each one with a typed marker,
 * `[REDACTED:github_token]`, so a trace still reads naturally ("the agent
 * exported a GitHub token") without the token itself.
 *
 * Three kinds of rule, applied in this order:
 *
 * 1. Known formats. Providers give their secrets recognisable prefixes and
 *    shapes (ghp_, AKIA, sk-ant-, xoxb-, JWTs, PEM key blocks). These are
 *    matched wherever they appear.
 * 2. Exact values from the project's .env files (`envValues`). A value the
 *    user stored as a secret is masked even if it has no known shape.
 * 3. Assignments. A long, high-entropy value right after a word like key,
 *    token, secret or password (`API_KEY=...`, `"token": "..."`). Entropy
 *    keeps ordinary settings (`token_limit = 4096`, `password: changeme`)
 *    readable.
 *
 * False positives cost readability, so the rules are deliberately narrow:
 * git SHAs and UUIDs are never treated as secrets on their own, and the
 * assignment rule ignores references (`$VAR`, `${VAR}`, `process.env.X`),
 * placeholders and paths.
 *
 * Redaction is idempotent: running it over already-redacted text changes
 * nothing, so it is safe to apply at every write.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** Marker used in place of a secret. */
export const marker = (type) => `[REDACTED:${type}]`;

const MARKER = /\[REDACTED:[a-z0-9_]+\]/i;

/**
 * Known secret formats. Order matters: more specific rules come first so a
 * value is labelled by the most precise type (an Anthropic key is also
 * shaped like an `sk-` key).
 *
 * `group` names the capture group holding the secret when the pattern also
 * matches context around it (a header name, an assignment); otherwise the
 * whole match is the secret.
 */
export const DEFAULT_RULES = [
  {
    type: 'private_key',
    pattern: /-----BEGIN ((?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?)-----[\s\S]*?-----END \1-----/g,
  },
  // Credential files an agent reads while it works (`cat ~/.netrc`,
  // `~/.docker/config.json`, `~/.m2/settings.xml`, a kubeconfig) and cookie
  // headers it sends or prints. Their secrets sit where the assignment rule
  // can't see them: after a space instead of `=`, inside XML, or under names
  // that aren't secret words on their own (`auth`, `sessionid`).
  // A kubeconfig's client key is a base64 PEM private key.
  { type: 'private_key', pattern: /(\bclient-key-data(?:\\*["'])?\s*:\s*(?:\\*["'])?)([A-Za-z0-9+/]{20,}={0,2})/g, group: 2 },
  // .netrc: `machine HOST login USER password SECRET`, in either order, one
  // line or several (newlines may arrive JSON-escaped as `\n`). Anchored on
  // `machine`/`default` plus `login`, so prose like "the default password
  // is ..." stays readable.
  {
    type: 'netrc_password',
    pattern: /(\b(?:machine(?:\s|\\[nrt])+(?:[^\s\\]|\\(?![nrt]))+|default)(?:\s|\\[nrt])+(?:(?:account|port)(?:\s|\\[nrt])+(?:[^\s\\]|\\(?![nrt]))+(?:\s|\\[nrt])+)*login(?:\s|\\[nrt])+(?:[^\s\\]|\\(?![nrt]))+(?:\s|\\[nrt])+(?:(?:account|port)(?:\s|\\[nrt])+(?:[^\s\\]|\\(?![nrt]))+(?:\s|\\[nrt])+)*password(?:\s|\\[nrt])+)((?:[^\s\\]|\\(?![nrt]))+)/g,
    group: 2,
    test: (value) => !/^\$/.test(value),
  },
  {
    type: 'netrc_password',
    pattern: /(\bmachine(?:\s|\\[nrt])+(?:[^\s\\]|\\(?![nrt]))+(?:\s|\\[nrt])+password(?:\s|\\[nrt])+)((?:[^\s\\]|\\(?![nrt]))+)(?=(?:\s|\\[nrt])+login(?:\s|\\[nrt]))/g,
    group: 2,
    test: (value) => !/^\$/.test(value),
  },
  // Docker's config.json stores registry logins as base64("user:password").
  {
    type: 'docker_auth',
    pattern: /(\\*"auth\\*"\s*:\s*\\*")([A-Za-z0-9+/]{8,}={0,2})(?=\\*")/g,
    group: 2,
    test: (value) => /^[^:\s]+:\S/.test(Buffer.from(value, 'base64').toString('utf8')),
  },
  // Maven settings.xml, NuGet.config and similar keep passwords as elements.
  {
    type: 'xml_password',
    pattern: /(<(password|passphrase|privateKeyPassphrase|ClearTextPassword)>)([^<]+)(?=<\/\2>)/gi,
    group: 3,
    test: (value) => value.trim() !== '' && !/^\s*\$\{/.test(value),
  },
  // Session cookies are bearer credentials. A `Cookie:` header's value is
  // name=value pairs; `Set-Cookie:` keeps its name and attributes readable.
  // Typed `secret`, like the curl `-H "Cookie: ..."` value in redactFlagSecrets.
  {
    type: 'secret',
    pattern: /((?<![\w-])Cookie(?:\\*["'])?\s*:\s*(?:\\*["'])?)([^\r\n"'\\]{8,})/gi,
    group: 2,
    test: (value) => /[^=\s;]=[^=\s;]/.test(value),
  },
  {
    type: 'secret',
    pattern: /(\bSet-Cookie(?:\\*["'])?\s*:\s*(?:\\*["'])?[^=;\s"'\\]+=)([^;\r\n"'\\]{8,})/gi,
    group: 2,
  },
  { type: 'github_token', pattern: /\bgithub_pat_[A-Za-z0-9_]{60,255}\b/g },
  { type: 'github_token', pattern: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { type: 'anthropic_key', pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}/g },
  { type: 'anthropic_key', pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { type: 'openrouter_key', pattern: /\bsk-or-[A-Za-z0-9_-]{16,}/g },
  // Real keys always mix in digits; requiring one keeps kebab-case slugs
  // that happen to start with `sk-` readable. The digit check runs via `test`
  // rather than a `(?=[A-Za-z_-]*\d)` lookahead so repeated `sk-` runs stay O(N).
  { type: 'openai_key', pattern: /\bsk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_-]{20,}/g, test: (match) => /\d/.test(match) },
  { type: 'google_api_key', pattern: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g },
  { type: 'gitlab_token', pattern: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { type: 'npm_token', pattern: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: 'huggingface_token', pattern: /\bhf_[A-Za-z0-9]{30,}\b/g },
  { type: 'sendgrid_key', pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g },
  { type: 'digitalocean_token', pattern: /\bdo[opr]_v1_[a-f0-9]{64}\b/g },
  { type: 'shopify_token', pattern: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g },
  // `pypi-` followed by the base64 of a macaroon whose location is pypi.org.
  { type: 'pypi_token', pattern: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}/g },
  { type: 'vault_token', pattern: /\bhv[sbr]\.[A-Za-z0-9_-]{24,}/g, test: (match) => /\d/.test(match) },
  { type: 'telegram_bot_token', pattern: /\b\d{5,16}:A[A-Za-z0-9_-]{34}(?![A-Za-z0-9_-])/g },
  { type: 'discord_webhook', pattern: /https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{60,}/g },
  { type: 'google_oauth_token', pattern: /\bya29\.[A-Za-z0-9_-]{30,}/g },
  { type: 'stripe_key', pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { type: 'stripe_key', pattern: /\bwhsec_[A-Za-z0-9]{16,}\b/g },
  { type: 'slack_token', pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { type: 'slack_webhook', pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g },
  { type: 'aws_access_key_id', pattern: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  {
    type: 'aws_secret_access_key',
    pattern: /(aws_?secret_?access_?key(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    group: 2,
  },
  { type: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  {
    type: 'authorization',
    pattern: /(\bAuthorization(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?(?:Bearer|Basic|Token|Bot)\s+)([A-Za-z0-9._~+/=-]{8,})/gi,
    group: 2,
  },
  { type: 'authorization', pattern: /(\b(?:x-api-key|api-key)(?:\\*["'])?\s*[:=]\s*(?:\\*["'])?)([A-Za-z0-9._~+/=-]{16,})/gi, group: 2 },
  // A bearer token outside an Authorization header: `TOKEN="Bearer …"`,
  // `-H "Bearer …"`, a client's error message. Only a generated-looking value,
  // so prose like "Bearer authentication" stays.
  { type: 'authorization', pattern: /(\bBearer\s+)([A-Za-z0-9._~+/-]{16,}=*)/gi, group: 2, test: (value) => looksLikeSecretValue(value) },
  // An Azure storage account key inside a connection string.
  { type: 'azure_storage_key', pattern: /(\bAccountKey=)([A-Za-z0-9+/]{86}==)/g, group: 2 },
  // The signature of a pre-signed URL (Azure SAS, S3, GCS): anyone holding the
  // URL can use it until it expires. The rest of the URL stays readable.
  { type: 'url_signature', pattern: /([?&](?:sig|X-Amz-Signature|X-Goog-Signature)=)([A-Za-z0-9%+/_-]{20,}={0,2})/gi, group: 2 },
];

// Words that mark the value after them as a secret, and the assignment shape
// around them: `NAME=value`, `name: value`, `"name": "value"`, including
// JSON-escaped quotes when values live inside serialized payloads.
// Scanned linearly around assignment operators (`:`, `=`, `:=`, `=>`) rather
// than via an unanchored backtracking regex so huge alphanumeric/base64 runs
// and repeated `secret_` identifiers stay strictly O(N).
const SINGLE_SECRET_END = /(?:api|access|secret|private|auth)key$|clientsecret$|secret$|token$|passwd$|password$|passphrase$|pwd$|credentials?$/i;
const COMPOUND_KEY_PREFIX = /(?:api|access|secret|private|auth|encryption|signing|master|hmac|jwt)$/i;
// `SMTP_PASS`, `DB_PW`: short password names, only as the name's last segment,
// so `BYPASS`, `PASS_RATE` and `pass_through` stay ordinary settings.
const LAST_SEGMENT_SECRET = /^(?:pass|pw)$/i;

const isAlnum = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isSep = (c) => c === 95 || c === 46 || c === 45; // _ . -
const isQuote = (c) => c === 34 || c === 39; // " '
const isSpace = (c, text, idx) => c === 32 || c === 9 || c === 10 || c === 13 || c === 12 || c === 11
  || (c > 127 && /\s/.test(text[idx]));
const isValueStop = (c, text, idx) => isSpace(c, text, idx)
  || c === 34 || c === 39 || c === 96 || c === 44 || c === 59 || c === 41 || c === 125 || c === 93 || c === 92;

/** Checks whether the identifier immediately before an operator contains a
 * secret-word segment (`api_key`, `token`, `password`, etc.) in O(|ident|).
 * Returns the matched prefix start index, or -1 if none. */
function secretPrefixStart(text, identEnd, floor) {
  if (identEnd <= floor || !isAlnum(text.charCodeAt(identEnd - 1))) return -1;
  // Walk backward over alternating `[A-Za-z0-9]+` segments separated by single `[_.-]`.
  const segs = [];
  let end = identEnd;
  let pos = identEnd;
  while (pos > floor) {
    while (pos > floor && isAlnum(text.charCodeAt(pos - 1))) pos -= 1;
    segs.push([pos, end]);
    if (pos - 2 >= floor && isSep(text.charCodeAt(pos - 1)) && isAlnum(text.charCodeAt(pos - 2))) {
      pos -= 1;
      end = pos;
    } else {
      break;
    }
  }
  const tailStart = segs[segs.length - 1][0];
  if (LAST_SEGMENT_SECRET.test(text.slice(segs[0][0], segs[0][1]))) return tailStart;
  let midMatchStart = -1;
  for (let i = segs.length - 1; i >= 0; i -= 1) {
    const [s, e] = segs[i];
    const seg = text.slice(s, e);
    const single = SINGLE_SECRET_END.exec(seg);
    if (single) {
      if (single.index === 0) return tailStart;
      if (midMatchStart === -1) midMatchStart = s + single.index;
    }
    if (i > 0) {
      const sepCode = text.charCodeAt(e);
      if (sepCode === 95 || sepCode === 45) { // _ or - (not .)
        const [ns, ne] = segs[i - 1];
        if (ne - ns === 3 && text.slice(ns, ne).toLowerCase() === 'key') {
          const compound = COMPOUND_KEY_PREFIX.exec(seg);
          if (compound) {
            if (compound.index === 0) return tailStart;
            if (midMatchStart === -1) midMatchStart = s + compound.index;
          }
        }
      }
    }
  }
  return midMatchStart;
}

/** Linear O(N) assignment-secret redactor. Every character is visited at most
 * once backward (bounded by `scanFloor`) and at most once forward. */
function redactAssignments(text, bump) {
  const n = text.length;
  let out = '';
  let outCursor = 0;
  let scanFloor = 0;

  for (let pos = 0; pos < n;) {
    const ch = text.charCodeAt(pos);
    if (ch !== 58 && ch !== 61) { pos += 1; continue; } // : or =
    const opStart = pos;
    const next = pos + 1 < n ? text.charCodeAt(pos + 1) : -1;
    const opEnd = (ch === 58 && next === 61) || (ch === 61 && next === 62) ? pos + 2 : pos + 1;

    // Scan backward from operator: \s* then optional \\*["'] then identifier.
    let i = opStart - 1;
    while (i >= scanFloor && isSpace(text.charCodeAt(i), text, i)) i -= 1;
    if (i >= scanFloor && isQuote(text.charCodeAt(i))) {
      i -= 1;
      while (i >= scanFloor && text.charCodeAt(i) === 92) i -= 1;
    }
    const identEnd = i + 1;
    const prefixStart = secretPrefixStart(text, identEnd, scanFloor);
    if (prefixStart === -1) {
      scanFloor = opEnd;
      pos = opEnd;
      continue;
    }

    // Scan forward from operator: \s* then optional \\*["'] then value.
    let j = opEnd;
    while (j < n && isSpace(text.charCodeAt(j), text, j)) j += 1;
    const qStart = j;
    while (j < n && text.charCodeAt(j) === 92) j += 1;
    if (j < n && isQuote(text.charCodeAt(j))) j += 1;
    else j = qStart;

    const valStart = j;
    if (valStart + 9 <= n && text.slice(valStart, valStart + 9).toLowerCase() === '[redacted') {
      scanFloor = opEnd;
      pos = opEnd;
      continue;
    }
    let valEnd = valStart;
    while (valEnd < n && !isValueStop(text.charCodeAt(valEnd), text, valEnd)) valEnd += 1;
    if (valEnd - valStart < 8) {
      scanFloor = opEnd;
      pos = opEnd;
      continue;
    }

    const value = text.slice(valStart, valEnd);
    const passwordish = /pass|pwd|(?:^|[_.-])pw$/i.test(text.slice(prefixStart, identEnd));
    const secret = passwordish
      ? looksLikeSecretValue(value, { minLength: 8, minEntropy: 2.5 })
      : looksLikeSecretValue(value);
    if (secret) {
      bump('secret');
      out += text.slice(outCursor, valStart) + marker('secret');
      outCursor = valEnd;
    }
    scanFloor = valEnd;
    pos = valEnd;
  }
  return outCursor > 0 ? out + text.slice(outCursor) : text;
}

// A flag whose name ends in a secret word: `--token`, `--api-key`,
// `--client-secret`, `--db-password`. `--max-tokens`, `--token-limit` and
// `--password-file` end in something else and are left alone.
const SPACED_SECRET_FLAG = /(?:api|access|secret|private|auth)key$|secret$|token$|passwd$|password$|pwd$/i;

/**
 * The value of a secret-named flag written with a space: `vault login --token
 * VALUE`, `cli --api-key VALUE`, `tool --password VALUE`. The `=` form is an
 * assignment and was already masked; with a space the same value was stored
 * as typed. The value checks are the assignment rule's, so `--token 4096`,
 * `--token $GH_TOKEN` and `--password-stdin` stay readable. One forward pass:
 * a value run holds no space or quote, so no flag inside it is read twice.
 */
function redactSpacedFlags(text, bump) {
  const n = text.length;
  let out = '';
  let outCursor = 0;
  for (let i = 0; i < n; i += 1) {
    if (text.charCodeAt(i) !== 45) continue; // '-'
    // At the head of a word only: `a--token` is not a flag.
    if (i > 0) {
      const prev = text.charCodeAt(i - 1);
      if (!isSpace(prev, text, i - 1) && !isQuote(prev) && prev !== 96 && prev !== 40) continue;
    }
    const nameStart = text.charCodeAt(i + 1) === 45 ? i + 2 : i + 1;
    let nameEnd = nameStart;
    while (nameEnd < n && (isAlnum(text.charCodeAt(nameEnd)) || isSep(text.charCodeAt(nameEnd)))) nameEnd += 1;
    if (nameEnd === nameStart) continue;
    i = nameEnd - 1;
    // Spaces or tabs only: a newline ends the command.
    let j = nameEnd;
    while (j < n && (text.charCodeAt(j) === 32 || text.charCodeAt(j) === 9)) j += 1;
    if (j === nameEnd || j >= n) continue;
    const name = text.slice(nameStart, nameEnd).replace(/[_.-]/g, '');
    if (!SPACED_SECRET_FLAG.test(name)) continue;
    // An optional quote, JSON-escaped or not, then the value.
    const qStart = j;
    while (j < n && text.charCodeAt(j) === 92) j += 1;
    if (j < n && isQuote(text.charCodeAt(j))) j += 1;
    else j = qStart;
    const valStart = j;
    // Already masked: the marker's `]` would otherwise end the value early.
    if (text.slice(valStart, valStart + 9).toLowerCase() === '[redacted') continue;
    // Another flag, not a value: `psql --password --username postgres` uses
    // --password as a boolean. Same rule as FLAG_SECRET in src/report.mjs.
    if (text.charCodeAt(valStart) === 45) continue;
    let valEnd = valStart;
    while (valEnd < n && !isValueStop(text.charCodeAt(valEnd), text, valEnd)) valEnd += 1;
    const value = text.slice(valStart, valEnd);
    const secret = /pass|pwd/i.test(name)
      ? looksLikeSecretValue(value, { minLength: 8, minEntropy: 2.5 })
      : looksLikeSecretValue(value);
    if (!secret) continue;
    bump('secret');
    out += text.slice(outCursor, valStart) + marker('secret');
    outCursor = valEnd;
    i = valEnd - 1;
  }
  return outCursor > 0 ? out + text.slice(outCursor) : text;
}

/**
 * Masks a password or token written out in URL userinfo (`scheme://user:pass@host`,
 * `scheme://:pass@host`, high-entropy `scheme://token@host`) and in `curl`/`wget`
 * `-u user:password` (`-u`, `--user`, `--proxy-user`, `--user=`). User names,
 * `$VAR` references, placeholders, already-masked values, and low-entropy
 * usernames like `git@` or `oauth2@` stay readable. Scanned linearly so long
 * runs without `@` or `:` cannot backtrack.
 */
function redactBasicAuth(text, bump) {
  const n = text.length;
  const CODE_SPACE = (c) => c === 32 || c === 9 || c === 10 || c === 13;
  const CODE_AT = 64;
  const CODE_COLON = 58;
  const CODE_SLASH = 47;
  const CODE_BACKSLASH = 92;
  const CODE_LT = 60;
  const CODE_GT = 62;
  const CODE_DOLLAR = 36;
  const CODE_BRACKET = 91;
  const CODE_QUOTE = (c) => c === 34 || c === 39 || c === 96;
  const FLAGS = ['-u', '--user', '--proxy-user'];
  // curl and wget may be reached through an absolute path (`/usr/bin/curl`),
  // a `.exe` suffix or quotes, and through a short list of words that only wrap
  // a command (`time curl`, `env FOO=1 curl`, `xargs curl`, `nohup curl`,
  // `sudo -E curl`). Reading only a bare first word missed all of these and kept
  // the password readable. The path is bounded and takes no delimiter, so a long
  // run of quotes or brackets cannot backtrack (see the timing test); the
  // lookahead keeps a program whose name merely ends in curl out of it.
  const AUTH_PROGRAMS = /(?:^|[|;&("'`]\s*)(?:(?:sudo(?:\s+-\S{1,40}){0,8}|time|env(?:\s+\w{1,40}=\S{1,80}){0,8}|xargs(?:\s+-\S{1,40}){0,8}|nohup|command|exec|nice(?:\s+-n\s+\d{1,3})?)\s+){0,4}(?:[^\s"'`(;&|]{0,200}[\/\\])?(?:curl|wget)(?:\.exe)?(?=["']?(?:\s|$))/;
  let out = '';
  let outCursor = 0;

  const startOf = (start, end) => {
    if (start >= end) return -1;
    let k = start;
    while (k < end && CODE_QUOTE(text.charCodeAt(k))) k += 1;
    if (k >= end || text.charCodeAt(k) === CODE_DOLLAR || text.charCodeAt(k) === CODE_BRACKET) return -1;
    return k;
  };
  // A password run ends at whitespace, a quote, or `@`, and never swallows an
  // already-masked value (`#api:[REDACTED:gitlab_token]@host`).
  const endOf = (start) => {
    let k = start;
    while (k < n) {
      const c = text.charCodeAt(k);
      if (CODE_SPACE(c) || CODE_QUOTE(c) || c === CODE_AT || c === CODE_BRACKET) break;
      k += 1;
    }
    return k;
  };
  const mask = (prefixEnd, passwordEnd, type) => {
    bump(type);
    out += text.slice(outCursor, prefixEnd) + marker(type);
    outCursor = passwordEnd;
  };

  for (let i = 0; i < n; i += 1) {
    const c = text.charCodeAt(i);

    // scheme://user:password@host, scheme://:password@host, or scheme://token@host.
    // Anchored at `://` after a valid scheme so arbitrary text cannot trigger it.
    if (c === CODE_COLON && text.charCodeAt(i + 1) === CODE_SLASH && text.charCodeAt(i + 2) === CODE_SLASH) {
      let schemeStart = i;
      while (schemeStart > outCursor && /[A-Za-z0-9+.-]/.test(text[schemeStart - 1])) schemeStart -= 1;
      const validScheme = schemeStart < i && /[A-Za-z]/.test(text[schemeStart]);
      if (!validScheme) { i += 2; continue; }
      let at = i + 3;
      while (at < n) {
        const a = text.charCodeAt(at);
        if (CODE_SPACE(a) || CODE_QUOTE(a) || a === CODE_AT || a === CODE_SLASH
          || a === CODE_BACKSLASH || a === CODE_LT || a === CODE_GT) break;
        at += 1;
      }
      if (at >= n || text.charCodeAt(at) !== CODE_AT || at + 1 >= n || !/[A-Za-z0-9._[\]-]/.test(text[at + 1])) {
        i += 2;
        continue;
      }
      let colon = -1;
      for (let k = i + 3; k < at; k += 1) if (text.charCodeAt(k) === CODE_COLON) { colon = k; break; }
      const secretStart = colon >= 0 ? colon + 1 : i + 3;
      const secret = text.slice(secretStart, at);
      const shouldMask = Boolean(secret) && !MARKER.test(secret) && (
        colon >= 0
          ? (!REFERENCE.test(secret) && !PLACEHOLDER.test(secret))
          : looksLikeSecretValue(secret)
      );
      if (shouldMask) mask(secretStart, at, 'url_credentials');
      i = at;
      continue;
    }

    // curl -u/--user/--proxy-user user:password, at the start of a word.
    if (c !== 45 || (i > 0 && !CODE_SPACE(text.charCodeAt(i - 1)))) continue; // '-'
    const flag = FLAGS.find((f) => text.startsWith(f, i));
    if (!flag) continue;
    // Only curl (and wget) take a password here. `docker run -u 1000:1000` and
    // `docker exec -u root:root` name a user and a group, not a password, and
    // the recorder would lose real evidence if those were masked.
    const commandStart = text.lastIndexOf('\n', i) + 1;
    if (!AUTH_PROGRAMS.test(text.slice(commandStart, i))) continue;
    let k = i + flag.length;
    while (k < n && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9)) k += 1;
    if (text.charCodeAt(k) === 61) { k += 1; while (k < n && (text.charCodeAt(k) === 32 || text.charCodeAt(k) === 9)) k += 1; }
    while (k < n && CODE_QUOTE(text.charCodeAt(k))) k += 1;
    let colon = -1;
    for (let j = k; j < n; j += 1) {
      const v = text.charCodeAt(j);
      if (CODE_SPACE(v) || CODE_QUOTE(v)) break;
      if (v === CODE_COLON) { colon = j; break; }
    }
    if (colon < 0) continue;
    const start = startOf(colon + 1, n);
    const end = start < 0 ? -1 : endOf(start);
    if (end > start) mask(start, end, 'authorization');
  }
  return outCursor > 0 ? out + text.slice(outCursor) : text;
}

/** The programs whose short flags mean a secret, and the flags themselves.
 * A flag only counts for the program that owns it: `-a` is a password in
 * redis-cli and nothing in `ls -a`. */
const FLAG_SECRETS = [
  // docker & friends: `-p` is a password only for `login`.
  { flag: '-p', programs: /^(?:docker|podman|nerdctl|buildah)$/, needs: /^login$/ },
  // mysql-family: the password is glued (`-pSECRET`); spaced, `-p` is a port.
  { flag: '-p', programs: /^(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)$/, glued: true },
  // sshpass has no port flag: `-p SECRET` (its documented form) and `-pSECRET`.
  { flag: '-p', programs: /^sshpass$/ },
  { flag: '-P', programs: /^sqlcmd$/ },
  { flag: '-a', programs: /^redis-cli$/ },
  { flag: '--pass', programs: /^redis-cli$/ },
  { flag: '--account-key', programs: /^az$/ },
  { flag: '-pass', programs: /^openssl$/, strip: /^(?:pass:)?/ },
  // `openssl enc -k PASSWORD` and the raw key `-K HEX`; exact, so `-keyform`,
  // `-kdf` and `-kfile` stay readable.
  { flag: '-k', programs: /^openssl$/, exact: true },
  { flag: '-K', programs: /^openssl$/, exact: true },
  // Java keystores. `-storepass:env NAME` / `:file` are references: exact skips them.
  ...['-storepass', '-keypass', '-srcstorepass', '-deststorepass', '-srckeypass', '-destkeypass', '-new']
    .map((flag) => ({ flag, programs: /^(?:keytool|jarsigner)$/, exact: true })),
  // Archives: `zip -P PASSWORD`, and 7-Zip's `-pPASSWORD`, which is glued only
  // (a bare `-p` makes 7z prompt).
  { flag: '-P', programs: /^(?:zip|unzip|zipcloak)$/, exact: true },
  { flag: '-p', programs: /^(?:7z|7za|7zr|7zz)$/, glued: true },
  // `az login -u NAME -p PASSWORD` (a service principal's secret, too).
  { flag: '-p', programs: /^az$/, needs: /^login$/, exact: true },
  // `twine upload -u __token__ -p pypi-…`.
  { flag: '-p', programs: /^twine$/, exact: true },
  // `gh secret set NAME --body VALUE`; `secret` must be gh's subcommand, so an
  // issue titled "secret" keeps its `--body`.
  { flag: '--body', programs: /^gh$/, needs: /^secret$/, adjacent: true, exact: true },
  { flag: '-b', programs: /^gh$/, needs: /^secret$/, adjacent: true, exact: true },
  // Samba: `-U user%password`; the user stays, the part after `%` is masked.
  { flag: '-U', programs: /^(?:smbclient|rpcclient|smbcacls|smbget)$/, after: '%' },
  { flag: '--user', programs: /^(?:smbclient|rpcclient|smbcacls|smbget)$/, after: '%' },
  // The secret is the value of a named header, not the argument after `-H`.
  { flag: '-H', programs: /^curl$/, header: /^cookie\s*:\s*/i },
  { flag: '--header', programs: /^curl$/, header: /^cookie\s*:\s*/i },
];

/** Strips what a tool call's JSON wrapper leaves in front of a word, so
 * `{"command":"docker` is seen as `docker`. */
const bareWord = (word) => String(word ?? '').replace(/^[^A-Za-z0-9_./-]+/u, '').replace(/["'`]+$/u, '');
const programOf = (word) => {
  const bare = bareWord(word);
  return bare.includes('/') ? bare.slice(bare.lastIndexOf('/') + 1) : bare;
};

/**
 * Secrets behind a named flag of the program that means it, where the generic
 * assignment rule does not reach: `docker login -p`, `mysql -pSECRET`,
 * `redis-cli -a`, `az --account-key`, `openssl -pass pass:`, keystore,
 * archive and `smbclient -U user%password` passwords, and the value of a
 * `Cookie:` header on curl. Scanned linearly; a value is masked, never a flag.
 */
function redactFlagSecrets(text, bump) {
  const n = text.length;
  const CODE_SPACE = (c) => c === 32 || c === 9 || c === 10 || c === 13;
  const CODE_QUOTE = (c) => c === 34 || c === 39 || c === 96;
  const found = [];

  // What the command being read has said so far, kept per table entry: where
  // its program first appeared, and whether its subcommand follows it. Nothing
  // accumulates per word, so a long line stays one linear pass and a flag is a
  // table lookup: `docker login -p X && mkdir -p build` still resets here, so
  // the second `-p` cannot look like a password.
  const state = FLAG_SECRETS.map(() => ({ at: -1, needsSeen: false }));
  let wordIndex = 0;
  let wordStart = -1;

  const note = (word) => {
    if (word) {
      for (let r = 0; r < FLAG_SECRETS.length; r += 1) {
        const rule = FLAG_SECRETS[r];
        const seen = state[r];
        if (seen.at < 0) { if (rule.programs.test(word)) seen.at = wordIndex; }
        else if (rule.needs && !seen.needsSeen && rule.needs.test(word)
          && (!rule.adjacent || wordIndex === seen.at + 1)) seen.needsSeen = true;
      }
    }
    wordIndex += 1;
  };
  const flushWord = (at) => {
    if (wordStart >= 0) { note(programOf(text.slice(wordStart, at))); wordStart = -1; }
  };
  const newCommand = () => {
    for (const seen of state) { seen.at = -1; seen.needsSeen = false; }
    wordIndex = 0;
  };

  for (let i = 0; i < n; i += 1) {
    const c = text.charCodeAt(i);

    // `&&`, `||`, `;`, `|` and a lone `&` begin a new command, and a newline a
    // new line: neither inherits the program named before it.
    if (c === 59 || c === 124 || c === 38 || c === 10 || c === 13) {
      flushWord(i);
      if (c === 38 && text.charCodeAt(i + 1) === 38) i += 1;
      newCommand();
      continue;
    }
    // A quote ends a word, so a JSON-wrapped command reads like a bare one.
    if (CODE_SPACE(c) || CODE_QUOTE(c) || c === 58 || c === 44 || c === 123 || c === 125) {
      flushWord(i);
      continue;
    }
    // '-' at the head of a word is a flag; inside one it is part of the name.
    if (c !== 45 || wordStart >= 0) {
      if (wordStart < 0) wordStart = i;
      continue;
    }

    let masked = false;
    for (let r = 0; r < FLAG_SECRETS.length && !masked; r += 1) {
      const rule = FLAG_SECRETS[r];
      if (!text.startsWith(rule.flag, i) || text.startsWith(`${rule.flag}-`, i)) continue;
      const seen = state[r];
      if (seen.at < 0) continue;
      // `docker login`: `-p` is a password only for this subcommand.
      if (rule.needs && !seen.needsSeen) continue;

      let valueStart = i + rule.flag.length;
      // An exact flag is the whole word: `-k` is not the start of `-keyform`.
      if (rule.exact && valueStart < n) {
        const next = text.charCodeAt(valueStart);
        if (!(CODE_SPACE(next) || CODE_QUOTE(next) || next === 61)) continue;
      }
      if (text.charAt(valueStart) === '=') valueStart += 1;
      const glued = valueStart < n && !CODE_SPACE(text.charCodeAt(valueStart)) && !CODE_QUOTE(text.charCodeAt(valueStart));
      // mysql takes the password glued; the spaced form is a port.
      if (rule.glued && !glued) continue;
      if (!glued) while (valueStart < n && (text.charCodeAt(valueStart) === 32 || text.charCodeAt(valueStart) === 9)) valueStart += 1;
      if (valueStart >= n) continue;

      // A header's secret is the value after `Cookie:`, up to the closing quote.
      if (rule.header) {
        // Remember the opening quote: a cookie string holds spaces and
        // semicolons, so only its closing quote (or the line end) ends it.
        const openQuote = CODE_QUOTE(text.charCodeAt(valueStart)) ? text.charCodeAt(valueStart) : 0;
        if (openQuote) valueStart += 1;
        const header = rule.header.exec(text.slice(valueStart, valueStart + 32));
        if (!header) continue;
        valueStart += header[0].length;
        // Already masked by the cookie rule: masking again would count it twice.
        if (text.startsWith('[REDACTED', valueStart)) continue;
        let valueEnd = valueStart;
        while (valueEnd < n) {
          const hc = text.charCodeAt(valueEnd);
          if (openQuote ? hc === openQuote : (CODE_SPACE(hc) || CODE_QUOTE(hc))) break;
          if (hc === 10 || hc === 13) break;
          valueEnd += 1;
        }
        if (valueEnd - valueStart < 8) continue;
        found.push([valueStart, valueEnd]);
        i = valueEnd - 1;
        masked = true;
        continue;
      }

      if (rule.strip) {
        const strip = rule.strip.exec(text.slice(valueStart, valueStart + 8));
        if (strip) valueStart += strip[0].length;
      }
      if (CODE_QUOTE(text.charCodeAt(valueStart))) valueStart += 1;
      let valueEnd = valueStart;
      while (valueEnd < n) {
        const vc = text.charCodeAt(valueEnd);
        if (CODE_SPACE(vc) || CODE_QUOTE(vc)) break;
        valueEnd += 1;
      }
      // `user%password`: only what follows the separator is the secret.
      if (rule.after) {
        // Searched inside this value only, so the scan stays linear.
        const sep = text.slice(valueStart, valueEnd).indexOf(rule.after);
        if (sep < 0) continue;
        valueStart += sep + 1;
      }
      if (valueEnd - valueStart < 6) continue;
      const value = text.slice(valueStart, valueEnd);
      // A reference is not the secret, and masking twice would nest markers.
      if (value[0] === '$' || value.startsWith('[REDACTED')) continue;
      found.push([valueStart, valueEnd]);
      i = valueEnd - 1;
      masked = true;
    }
    if (!masked) wordStart = i;
  }

  if (!found.length) return text;
  let out = '';
  let outCursor = 0;
  for (const [start, end] of found) {
    bump('secret');
    out += text.slice(outCursor, start) + marker('secret');
    outCursor = end;
  }
  return out + text.slice(outCursor);
}

/** Key names whose value is a credential, per program. */
const NPM_SECRET_KEY = /(?:_authtoken|_auth|_password|npmauthtoken|npmauthident)$/i;
const AWS_SECRET_KEY = /(?:^|\.)aws_(?:secret_access_key|session_token)$/i;
const GIT_SECRET_KEY = /\.[a-z0-9-]*(?:token|password|passwd|secret|smtppass|apikey)$/i;
const RCLONE_SECRET_KEY = /^(?:pass|password|token|secret_access_key|client_secret|key|account_key|sas_url|session_token|bearer_token|api_key)$/i;

/**
 * Where a command's positional words hold a secret. Each handler gets the
 * positional words after the program (flags left out) and its flags, and
 * returns the indexes of the words to mask.
 */
const POSITIONAL_SECRETS = [
  // `npm config set //registry.npmjs.org/:_authToken VALUE`, `npm set …`,
  // `yarn config set npmAuthToken VALUE`. Legacy npm tokens are UUIDs, so the
  // key, not the value's shape, decides.
  { programs: /^(?:npm|pnpm|yarn)$/, takesValue: /^(?:-C|--prefix|--userconfig|--globalconfig|--registry|--dir|--cwd|--location|--workspace|-w|--filter|--cache)$/, find: (w) => {
    const k = w[0] === 'config' && w[1] === 'set' ? 2 : w[0] === 'set' ? 1 : -1;
    return k > 0 && NPM_SECRET_KEY.test(w[k] ?? '') ? [k + 1] : [];
  } },
  // `aws configure set aws_secret_access_key VALUE` (also `profile.x.aws_…`).
  { programs: /^aws$/, takesValue: /^(?:--profile|--region|--output|--endpoint-url|--query|--ca-bundle|--color|--cli-read-timeout|--cli-connect-timeout|--cli-binary-format)$/, find: (w) => (w[0] === 'configure' && w[1] === 'set' && AWS_SECRET_KEY.test(w[2] ?? '') ? [3] : []) },
  // `git config [--global] github.token VALUE`, and git 2.46's `git config set`.
  // Global options before the subcommand take a value too: `git -C /repo`, `-c k=v`.
  { programs: /^git$/, takesValue: /^(?:-C|-c|--git-dir|--work-tree|--namespace|--config-env|-f|--file|--blob|--type|--default|--comment|--value)$/, find: (w) => {
    if (w[0] !== 'config') return [];
    const k = w[1] === 'set' ? 2 : 1;
    return GIT_SECRET_KEY.test(w[k] ?? '') ? [k + 1] : [];
  } },
  // `rclone config create NAME TYPE key value …` / `config update NAME key value …`.
  { programs: /^rclone$/, takesValue: /^(?:--config|--log-file|--log-level|--cache-dir)$/, find: (w) => {
    const first = w[0] !== 'config' ? -1 : w[1] === 'create' ? 4 : w[1] === 'update' ? 3 : -1;
    const hits = [];
    if (first > 0) for (let k = first; k + 1 < w.length; k += 2) if (RCLONE_SECRET_KEY.test(w[k])) hits.push(k + 1);
    return hits;
  } },
  // `htpasswd -b[c] FILE USER PASSWORD`, `htpasswd -nb USER PASSWORD`: with
  // -b the password is the last operand. `-C cost` / `-r rounds` take a value.
  { programs: /^htpasswd$/, takesValue: /^-[A-Za-z]*[Cr]$/, find: (w, flags) => {
    const short = flags.filter((f) => /^-[A-Za-z]+$/.test(f)).join('');
    if (!short.includes('b')) return [];
    return [short.includes('n') ? 1 : 2];
  } },
];

/**
 * Commands that read a secret from standard input, so whatever `echo`,
 * `printf` or a `<<<` here-string feeds them is that secret:
 * `echo PW | docker login --password-stdin`, `echo TOKEN | gh auth login
 * --with-token`, `echo PW | sudo -S …`, `echo 'user:PW' | chpasswd`.
 * Returns 'secret', 'userpass' (chpasswd's `user:password` lines) or null.
 */
const STDIN_SECRET_FLAG = /^--(?:password|passwd|token|secret)-stdin$|^--stdin-(?:password|token)$|^--with-token$/;
const STDIN_PROGRAMS = /^(?:echo|printf|sudo|chpasswd|passwd|htpasswd|gpg2?|openssl|docker|podman|wrangler|cryptsetup|vault)$/;
function readsSecretFromStdin(grouped) {
  // A quoted `sh -c "docker login --password-stdin"` is one grouped word here.
  const words = grouped.flatMap((w) => w.split(/\s+/));
  if (words.some((w) => STDIN_SECRET_FLAG.test(w))) return 'secret';
  // The program and at most two wrappers before it (`sudo env docker …`):
  // each look reads the rest of the command once, so the scan stays linear.
  for (let k = 0, looked = 0; k < words.length && looked < 3; k += 1) {
    const name = programOf(words[k]);
    if (!STDIN_PROGRAMS.test(name) || name === 'echo' || name === 'printf') continue;
    looked += 1;
    const rest = words.slice(k + 1);
    const has = (...pair) => rest.some((w, i) => w === pair[0] && (pair.length === 1 || rest[i + 1] === pair[1]));
    if (name === 'chpasswd') return 'userpass';
    if (name === 'sudo') {
      // Options come before the command; -u/-g/-p/-C/-h/-U/-r/-t/-D take a value.
      for (let i = 0; i < rest.length && rest[i][0] === '-'; i += 1) {
        if (rest[i] === '--stdin' || /^-[A-Za-z]*S[A-Za-z]*$/.test(rest[i])) return 'secret';
        if (/^-[ugpChUrtD]$/.test(rest[i])) i += 1;
      }
    }
    if (name === 'passwd' && has('--stdin')) return 'secret';
    if (name === 'htpasswd' && rest.some((w) => /^-[A-Za-z]*i[A-Za-z]*$/.test(w))) return 'secret';
    if (/^gpg2?$/.test(name) && (has('--passphrase-fd', '0') || has('--passphrase-fd=0'))) return 'secret';
    if (name === 'openssl' && rest.some((w, i) => /^-pass(?:in|out)?$/.test(w) && /^(?:stdin|fd:0)$/.test(rest[i + 1] ?? ''))) return 'secret';
    if ((name === 'docker' || name === 'podman') && rest[0] === 'secret' && rest[1] === 'create' && rest.slice(2).includes('-')) return 'secret';
    if (name === 'wrangler' && has('secret', 'put')) return 'secret';
    if (name === 'cryptsetup' && (has('--key-file', '-') || has('--key-file=-') || has('-d', '-'))) return 'secret';
    if (name === 'vault' && rest[0] === 'login' && rest.includes('-')) return 'secret';
  }
  return null;
}

/**
 * The words `echo` or `printf` prints, as [start, end] spans: echo's operands
 * after its -n/-e/-E options, printf's arguments (or its format when it has
 * none and no `%`). Null for anything else, or when the output is built by a
 * command substitution, which is not the secret itself.
 */
function printedWords(text, words) {
  const at = words.findIndex(([start, end]) => {
    const name = programOf(text.slice(start, end));
    return name === 'echo' || name === 'printf' || STDIN_PROGRAMS.test(name) || POSITIONAL_SECRETS.some((h) => h.programs.test(name));
  });
  if (at < 0) return null;
  const name = programOf(text.slice(words[at][0], words[at][1]));
  if (name !== 'echo' && name !== 'printf') return null;
  const tail = text.slice(words[at][1], words.at(-1)[1]);
  if (tail.includes('`') || tail.includes('$(')) return null;
  let operands = words.slice(at + 1);
  if (name === 'echo') {
    while (operands.length && /^-[neE]+$/.test(text.slice(operands[0][0], operands[0][1]))) operands = operands.slice(1);
    return operands;
  }
  while (operands.length && text.slice(operands[0][0], operands[0][1]) === '--') operands = operands.slice(1);
  if (operands.length > 1) return operands.slice(1);
  return operands.length && !text.slice(operands[0][0], operands[0][1]).includes('%') ? operands : null;
}

/**
 * Secrets a command takes as a positional argument rather than behind a flag
 * or after `=`: `npm config set …:_authToken VALUE`, `aws configure set
 * aws_secret_access_key VALUE`, `git config github.token VALUE`, rclone's
 * `key value` pairs and `htpasswd -b`'s password. Words are split on spaces
 * and quotes (so a JSON-wrapped command reads like a bare one), commands on
 * `;`, `|`, `&` and newlines. One pass; each command's words are read once.
 */
function redactPositionalSecrets(text, bump, { positional = true, stdin = true, replacement = marker('secret') } = {}) {
  const n = text.length;
  const found = [];
  // Two passes over the same words. The positional pass groups a quoted
  // argument only after a positional program, as before, so a command quoted
  // inside `sh -c "…"` or `echo "…" >> file` is still read word by word. The
  // stdin pass groups one after echo/printf and the stdin readers, so a fed
  // value holding `;` or `|` stays one value.
  const scan = (stdinPass) => {
  let words = [];
  let wordStart = -1;
  const isBoundary = (c, i) => c === 32 || c === 9 || c === 34 || c === 39 || c === 96
    || (c === 92 && (text.charCodeAt(i + 1) === 34 || text.charCodeAt(i + 1) === 39));
  // Once the command's program is known, a quoted argument (`'a;b'`, `"a|b"`,
  // or JSON-escaped `\"a&b\"`) is one word, so `;`, `&` or `|` inside a
  // password does not end the command. Before the program, quotes are only
  // boundaries: `"cmd": "npm …"` must not become one word. `noClose` remembers
  // where a quote of each kind was already found unmatched, so a line full of
  // stray quotes is still read once.
  let programSeen = false;
  const noClose = { 34: -1, 39: -1, 92: -1 };
  const quotedEnd = (i) => {
    const c = text.charCodeAt(i);
    const escaped = c === 92;
    const q = escaped ? text.charCodeAt(i + 1) : c;
    if (q !== 34 && q !== 39) return null;
    const prev = i > 0 ? text.charCodeAt(i - 1) : 32;
    if (!(prev === 32 || prev === 9 || prev === 61)) return null;
    const kind = escaped ? 92 : q;
    if (i < noClose[kind]) return null;
    const open = escaped ? 2 : 1;
    for (let j = i + open; j < n; j += 1) {
      const d = text.charCodeAt(j);
      if (d === 10 || d === 13) { noClose[kind] = j; return null; }
      if (escaped ? (d === 92 && text.charCodeAt(j + 1) === q) : (d === q && text.charCodeAt(j - 1) !== 92)) {
        return { start: i + open, end: j, next: j + open };
      }
    }
    noClose[kind] = n;
    return null;
  };
  const pushWord = (start, end) => {
    words.push([start, end]);
    if (!programSeen) {
      const name = programOf(text.slice(start, end));
      programSeen = stdinPass ? STDIN_PROGRAMS.test(name) : POSITIONAL_SECRETS.some((h) => h.programs.test(name));
    }
  };
  // A value fed to a command that reads a secret from stdin: what the command
  // before the pipe printed, or the command's own `<<<` here-string.
  let printed = null;
  const maskFed = ([start, end], kind) => {
    if (kind === 'userpass') {
      const colon = text.indexOf(':', start);
      if (colon < 0 || colon >= end - 1) return;
      start = colon + 1;
    }
    const value = text.slice(start, end);
    if (end - start < 4 || MARKER.test(value) || value.startsWith('[REDACTED') || REFERENCE.test(value) || PLACEHOLDER.test(value)) return;
    found.push([start, end]);
  };
  const endCommand = (pipe = false) => {
    programSeen = false;
    if (!words.length) return;
    const fedBy = printed;
    printed = null;
    const texts = words.map(([start, end]) => text.slice(start, end));
    const kind = stdinPass ? readsSecretFromStdin(texts) : null;
    if (kind) {
      for (const span of fedBy ?? []) maskFed(span, kind);
      texts.forEach((w, k) => {
        if (w === '<<<' && k + 1 < words.length) maskFed(words[k + 1], kind);
        else if (w.startsWith('<<<') && w.length > 3) maskFed([words[k][0] + 3, words[k][1]], kind);
      });
    }
    if (pipe && stdinPass) printed = printedWords(text, words);
    if (stdinPass) { words = []; return; }
    let handler = null;
    let at = 0;
    for (; at < words.length && !handler; at += 1) {
      const name = programOf(text.slice(words[at][0], words[at][1]));
      handler = POSITIONAL_SECRETS.find((h) => h.programs.test(name)) ?? null;
    }
    if (handler) {
      const positional = [];
      const flags = [];
      for (let k = at; k < words.length; k += 1) {
        const w = text.slice(words[k][0], words[k][1]);
        if (w.length > 1 && w[0] === '-') {
          flags.push(w);
          if (handler.takesValue?.test(w)) k += 1;
        } else positional.push(k);
      }
      const values = positional.map((k) => text.slice(words[k][0], words[k][1]));
      for (const index of handler.find(values, flags)) {
        if (index >= positional.length) continue;
        const [start, end] = words[positional[index]];
        const value = text.slice(start, end);
        if (end - start < 6 || MARKER.test(value) || REFERENCE.test(value) || PLACEHOLDER.test(value)) continue;
        found.push([start, end]);
      }
    }
    words = [];
  };
  for (let i = 0; i <= n; i += 1) {
    const c = i < n ? text.charCodeAt(i) : 10;
    if (programSeen && wordStart < 0 && (c === 34 || c === 39 || c === 92)) {
      const quoted = quotedEnd(i);
      if (quoted) {
        pushWord(quoted.start, quoted.end);
        i = quoted.next - 1;
        continue;
      }
    }
    const separator = c === 59 || c === 124 || c === 38 || c === 10 || c === 13;
    if (separator || isBoundary(c, i)) {
      if (wordStart >= 0) { pushWord(wordStart, i); wordStart = -1; }
      // A single `|` (or `|&`) pipes; `||` does not.
      if (separator) endCommand(c === 124 && text.charCodeAt(i + 1) !== 124 && text.charCodeAt(i - 1) !== 124);
      continue;
    }
    if (wordStart < 0) wordStart = i;
  }
  };
  if (positional) scan(false);
  if (stdin) scan(true);
  if (!found.length) return text;
  found.sort((a, b) => a[0] - b[0]);
  let out = '';
  let outCursor = 0;
  for (const [start, end] of found) {
    if (start < outCursor) continue;
    bump('secret');
    out += text.slice(outCursor, start) + replacement;
    outCursor = end;
  }
  return out + text.slice(outCursor);
}

/** Masks secrets piped via echo/printf or fed via <<< here-strings to commands that read them from stdin. */
export function redactStdinSecrets(text, bump = () => {}, replacement = marker('secret')) {
  return redactPositionalSecrets(text, bump, { positional: false, stdin: true, replacement });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GIT_SHA = /^[0-9a-f]{7,40}$/i;
const REFERENCE = /^(?:\$|%|<|\{\{|process\.env|os\.environ|env\.|ENV\[)/;
const PATHLIKE = /^(?:\.{0,2}\/|~\/|[A-Za-z]:\\|https?:\/\/)/;
const URL_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const URL_CREDENTIALS = /^[a-z][a-z0-9+.-]*:\/\/[^/\s@]+@/i;
const SECRET_QUERY_PARAM = /^(?:.*(?:token|key|sig|signature|secret|auth|password|passwd|pwd)|code|x-amz-.*)$/i;
const SECRET_ENV_KEY = /(?:^|[_.-])(?:api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|client[_-]?secret|secret|token|passwd|password|pass|pwd|credentials?|auth[_-]?(?:key|token|secret)?|dsn|database[_-]?url|db[_-]?url|signing[_-]?key|webhook[_-]?(?:secret|url)|connection[_-]?(?:str|string|url|uri)|key)(?:[_.-]|$)/i;
const ORDINARY_SETTING = /^(?:[A-Za-z]+(?:[_-][A-Za-z]+)*\/[A-Za-z0-9+_.-]+|[a-z0-9-]+(?:\.[a-z0-9-]+)+|[a-z]{2,3}_[A-Z]{2}(?:\.[A-Za-z0-9-]+)?)$/;
const PLACEHOLDER = /^(?:(?:x+|\*+|\.+|-+)$|your[_-]|my[_-]|example|placeholder|changeme|redacted|dummy|test|null|none|undefined|true|false)/i;

function isOrdinaryUrl(value) {
  let parsed;
  try { parsed = new URL(value); } catch { return false; }
  if (parsed.username || parsed.password) return false;
  for (const [name, paramValue] of parsed.searchParams.entries()) {
    if (SECRET_QUERY_PARAM.test(name) || looksLikeSecretValue(paramValue, { minLength: 16, minEntropy: 3.5 })) return false;
  }
  for (const segment of parsed.pathname.split('/').filter(Boolean)) {
    if (looksLikeSecretValue(segment, { minLength: 14, minEntropy: 3.3 }) || (segment.length >= 24 && shannonEntropy(segment) >= 3.2)) return false;
  }
  return true;
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(value) {
  const text = String(value ?? '');
  if (!text) return 0;
  const counts = new Map();
  for (const char of text) counts.set(char, (counts.get(char) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/**
 * Does a value found after a secret word look like a real secret? Long and
 * mixed enough that it is not a setting, a word or a reference.
 */
export function looksLikeSecretValue(value, { minLength = 16, minEntropy = 3.5 } = {}) {
  const text = String(value ?? '');
  if (text.length < minLength) return false;
  if (MARKER.test(text) || UUID.test(text) || REFERENCE.test(text) || PATHLIKE.test(text) || PLACEHOLDER.test(text)) return false;
  // A SHA after "token" is still a git SHA most of the time (`--token-sha`,
  // `cache_key: <sha>`); hex secrets of the same length are rare enough to
  // accept the miss in exchange for never eating commit ids.
  if (GIT_SHA.test(text)) return false;
  if (/^\d+$/.test(text)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(text)).length;
  if (classes < 2) return false;
  return shannonEntropy(text) >= minEntropy;
}

/**
 * Values worth masking from a .env file's text. Short values, booleans,
 * numbers, references, and ordinary non-secret settings ("production",
 * "America/New_York", "smtp.example.com") are left readable, while
 * secret-named keys, URLs carrying credentials (`scheme://user:pass@host`),
 * and random credential-like values are masked.
 */
export function envSecretValues(content, { minLength = 8 } = {}) {
  const values = new Set();
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(line);
    if (!match) continue;
    const key = match[1];
    let value = match[2].trim();
    const quote = value[0];
    if ((quote === '"' || quote === "'") && value.endsWith(quote) && value.length >= 2) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, '');
    if (value.length < minLength) continue;
    if (/^(?:true|false|yes|no|on|off|null|none)$/i.test(value) || /^-?\d+(?:\.\d+)?$/.test(value)) continue;
    if (REFERENCE.test(value)) continue;
    if (URL_CREDENTIALS.test(value)) {
      values.add(value);
      continue;
    }
    const isFilePath = /^(?:\.{0,2}\/|~\/|[A-Za-z]:\\)/.test(value);
    if (isFilePath) continue;
    if (SECRET_ENV_KEY.test(key)) {
      values.add(value);
      continue;
    }
    if (URL_SCHEME.test(value)) {
      if (!isOrdinaryUrl(value)) values.add(value);
      continue;
    }
    if (PLACEHOLDER.test(value) || PATHLIKE.test(value) || ORDINARY_SETTING.test(value)) continue;
    if (looksLikeSecretValue(value)) values.add(value);
  }
  return [...values];
}

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Normalises user-defined patterns: `{ type?, pattern }` where pattern is a
 * RegExp or a string. Strings are compiled as regular expressions; every
 * pattern is made global. Invalid patterns throw with the offending source,
 * so a bad setting fails loudly instead of silently masking nothing.
 */
export function compileExtraPatterns(patterns = []) {
  return patterns.map((entry, index) => {
    const spec = typeof entry === 'string' || entry instanceof RegExp ? { pattern: entry } : entry ?? {};
    const type = String(spec.type ?? 'custom').toLowerCase().replace(/[^a-z0-9_]+/g, '_') || 'custom';
    let pattern = spec.pattern;
    try {
      if (typeof pattern === 'string') pattern = new RegExp(pattern, 'g');
      else if (pattern instanceof RegExp) pattern = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
      else throw new Error('pattern must be a string or RegExp');
    } catch (error) {
      throw new Error(`invalid redaction pattern #${index + 1} (${spec.pattern}): ${error.message}`);
    }
    if (pattern.test('')) throw new Error(`invalid redaction pattern #${index + 1} (${spec.pattern}): matches empty text`);
    pattern.lastIndex = 0;
    return { type, pattern, group: spec.group };
  });
}

/**
 * Builds a reusable redactor. Options:
 *   - enabled (default true): false returns text untouched, for local debugging.
 *   - envValues: exact values to mask (see envSecretValues).
 *   - extraPatterns: user-defined patterns (see compileExtraPatterns).
 *   - assignments (default true): the high-entropy key/token/secret rule.
 */
export function createRedactor({ enabled = true, envValues = [], extraPatterns = [], assignments = true } = {}) {
  const rules = [...DEFAULT_RULES, ...compileExtraPatterns(extraPatterns)].map((rule) => {
    const flags = rule.group && !rule.pattern.hasIndices ? `${rule.pattern.flags}d` : rule.pattern.flags;
    return { ...rule, pattern: new RegExp(rule.pattern.source, flags) };
  });
  const exactValues = [...new Set(envValues.map(String).filter((value) => value.length >= 6))]
    // Longest first, so a value that contains another is masked whole.
    .sort((a, b) => b.length - a.length);
  const envPattern = exactValues.length
    ? new RegExp(exactValues.map(escapeRegExp).join('|'), 'g')
    : null;

  function redactText(input) {
    const counts = {};
    if (!enabled || typeof input !== 'string' || !input) return { text: input, count: 0, counts };
    const bump = (type) => { counts[type] = (counts[type] ?? 0) + 1; };
    let text = input;
    const apply = ({ type, pattern, group, test }) => {
      pattern.lastIndex = 0;
      if (!group) {
        text = text.replace(pattern, (match) => {
          if (MARKER.test(match) || (test && !test(match))) return match;
          bump(type);
          return marker(type);
        });
        return;
      }
      let out = '';
      let cursor = 0;
      for (let m; (m = pattern.exec(text)) !== null;) {
        if (m[0].length === 0) { pattern.lastIndex += 1; continue; }
        const span = m.indices?.[group];
        const secret = m[group];
        if (!secret || !span || MARKER.test(secret) || (test && !test(secret))) continue;
        bump(type);
        out += text.slice(cursor, span[0]) + marker(type);
        cursor = span[1];
      }
      if (cursor > 0) text = out + text.slice(cursor);
    };
    for (const rule of rules) apply(rule);
    if (envPattern) {
      envPattern.lastIndex = 0;
      text = text.replace(envPattern, () => { bump('env_value'); return marker('env_value'); });
    }
    // After the exact .env values, so a password that is also a whole .env
    // value is already masked and is not counted twice.
    text = redactBasicAuth(text, bump);
    text = redactFlagSecrets(text, bump);
    text = redactPositionalSecrets(text, bump);
    if (assignments) {
      text = redactSpacedFlags(text, bump);
      text = redactAssignments(text, bump);
    }
    const count = Object.values(counts).reduce((sum, n) => sum + n, 0);
    return { text, count, counts };
  }

  function redactKeyedValue(key, input, bump) {
    if (!enabled || !key || typeof input !== 'string' || !input) return input;
    if (MARKER.test(input) || UUID.test(input) || GIT_SHA.test(input) || REFERENCE.test(input) || PATHLIKE.test(input) || PLACEHOLDER.test(input)) return input;
    if (/^authorization$/i.test(key)) {
      const auth = /^((?:Bearer|Basic|Token|Bot)\s+)([A-Za-z0-9._~+/=-]{8,})$/i.exec(input);
      if (auth) { bump('authorization'); return `${auth[1]}${marker('authorization')}`; }
      if (looksLikeSecretValue(input)) { bump('authorization'); return marker('authorization'); }
      return input;
    }
    if (/^(?:x-api-key|api-key)$/i.test(key) && /^[A-Za-z0-9._~+/=-]{16,}$/.test(input)) {
      bump('authorization');
      return marker('authorization');
    }
    if (/^aws_?secret_?access_?key$/i.test(key) && /^[A-Za-z0-9/+=]{40}$/.test(input)) {
      bump('aws_secret_access_key');
      return marker('aws_secret_access_key');
    }
    if (assignments && secretPrefixStart(key, key.length, 0) !== -1) {
      const passwordish = /pass|pwd/i.test(key);
      const isSecret = passwordish
        ? looksLikeSecretValue(input, { minLength: 8, minEntropy: 2.5 })
        : looksLikeSecretValue(input);
      if (isSecret) { bump('secret'); return marker('secret'); }
    }
    return input;
  }

  /** Redacts every string inside a JSON-like value (tool arguments, tool
   * results, HTTP headers), using parent object keys when values hold bare
   * credentials while leaving keys, numbers and structure alone. */
  function redactValue(value) {
    const counts = {};
    const merge = (more) => { for (const [type, n] of Object.entries(more)) counts[type] = (counts[type] ?? 0) + n; };
    const bump = (type) => { counts[type] = (counts[type] ?? 0) + 1; };
    const seen = new WeakMap();
    const walk = (node, parentKey = null) => {
      if (typeof node === 'string') {
        const result = redactText(node);
        merge(result.counts);
        return redactKeyedValue(parentKey, result.text, bump);
      }
      if (!node || typeof node !== 'object') return node;
      if (seen.has(node)) return seen.get(node);
      if (Array.isArray(node)) {
        const copy = [];
        seen.set(node, copy);
        for (const child of node) copy.push(walk(child, typeof child === 'string' ? parentKey : null));
        return copy;
      }
      const copy = {};
      seen.set(node, copy);
      for (const [key, child] of Object.entries(node)) copy[key] = walk(child, key);
      return copy;
    };
    const result = walk(value);
    const count = Object.values(counts).reduce((sum, n) => sum + n, 0);
    return { value: result, count, counts };
  }

  return { enabled, redact: redactText, redactValue };
}

const defaultRedactor = createRedactor();

/**
 * Redacts secrets in one string with the default rules.
 * Returns `{ text, count, counts }`, counts keyed by secret type.
 */
export function redact(text, options) {
  return (options ? createRedactor(options) : defaultRedactor).redact(text);
}

/** Like redact(), for any JSON-like value. Returns `{ value, count, counts }`. */
export function redactValue(value, options) {
  return (options ? createRedactor(options) : defaultRedactor).redactValue(value);
}

const OFF = /^(?:0|false|off|no|disabled?)$/i;

/**
 * Redaction options from RayTrace's settings (`~/.raytrace/config.env` or
 * the environment):
 *
 *   RAYTACE_REDACT=off               turn masking off, for local debugging
 *   RAYTACE_REDACT_PATTERNS=<file>   extra patterns: a JSON array of regular
 *                                    expressions, or of { "type", "pattern" }
 *   RAYTACE_REDACT_ENV_FILES=<a,b>   .env files whose values are masked
 *                                    exactly (default: ./.env)
 *
 * Never throws: a setting that cannot be read is reported in `warnings` and
 * left out, so a typo costs that one rule, not the recording.
 */
export function redactionSettings(env = process.env, { cwd = process.cwd(), readFile = readFileSync } = {}) {
  const warnings = [];
  if (OFF.test(String(env.RAYTACE_REDACT ?? '').trim())) return { options: { enabled: false }, warnings };

  let extraPatterns = [];
  const patternsSetting = String(env.RAYTACE_REDACT_PATTERNS ?? '').trim();
  if (patternsSetting) {
    try {
      const text = patternsSetting.startsWith('[') ? patternsSetting : readFile(resolve(cwd, patternsSetting), 'utf8');
      const parsed = JSON.parse(text);
      if (!Array.isArray(parsed)) throw new Error('expected a JSON array');
      compileExtraPatterns(parsed);
      extraPatterns = parsed;
    } catch (error) {
      warnings.push(`RAYTACE_REDACT_PATTERNS ignored: ${error.message}`);
    }
  }

  const envValues = [];
  const files = String(env.RAYTACE_REDACT_ENV_FILES ?? '.env').split(',').map((file) => file.trim()).filter(Boolean);
  for (const file of files) {
    try {
      envValues.push(...envSecretValues(readFile(resolve(cwd, file), 'utf8')));
    } catch (error) {
      // The default ./.env is optional; a file the user named is not.
      if (error.code !== 'ENOENT' || env.RAYTACE_REDACT_ENV_FILES) warnings.push(`RAYTACE_REDACT_ENV_FILES: cannot read ${file}: ${error.code ?? error.message}`);
    }
  }
  return { options: { enabled: true, extraPatterns, envValues }, warnings };
}
