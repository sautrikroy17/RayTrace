/**
 * Rules-first claim detection for builds and package installs (Part of #176).
 *
 * Scans an agent's messages for affirmative claims that a build succeeded or a
 * package/dependency was installed, then checks those claims chronologically
 * against the trace's recorded tool-call and runtime evidence.
 *
 * Designed for low false positives: ignores fenced code blocks, blockquotes,
 * questions, conditionals, future intent, negations, and passive descriptions
 * of pre-existing tools.
 */
import { bareCommand } from './exec-narrative.mjs';

const CONDITIONAL_PREFIX = /\b(?:if|when|once|until|unless|assuming|suppose|whether)\b/i;
const FUTURE_OR_INTENT_PREFIX = /\b(?:will|would|should|could|might|may|can|going to|need to|needs to|have to|plan to|planning to|about to|try to|trying to|attempting to|let me|i'll|we'll|next,?\s+i|to verify|to check)\b/i;
const NEGATION_PREFIX = /\b(?:not|n't|never|didn't|did not|haven't|have not|hasn't|has not|cannot|can't|couldn't|could not|unable to|failed to|without)\b/i;
const QUESTION_START = /^(?:did|does|do|has|have|had|will|would|can|could|should|is|are|was|were)\b/i;
const CLAUSE_BOUNDARY = /;\s*|,\s*(?:but|so|and|yet)\s+/gi;
const PASSIVE_INSTALLED = /\b(?:already|previously|pre-?installed|comes|shipped|usually|typically|often)\s+installed\b/i;

const BUILD_CLAIM_PATTERNS = [
  /\b(?:(?:the|this|project|production|typescript|ts|vite|webpack|next(?:\.js)?|cargo|go|maven|gradle)\s+)?build\s+(?:succeeded|passed|completed(?:\s+(?:successfully|cleanly))?|finished(?:\s+(?:successfully|cleanly))?|is\s+(?:green|passing|clean|successful))\b/i,
  /\b(?:compiled|compiles|built|bundled)\s+(?:successfully|cleanly|without\s+(?:any\s+)?errors?|with\s+(?:0|zero|no)\s+errors?)\b/i,
  /\b(?:i(?:'ve|\s+have)?|we(?:'ve|\s+have)?)\s+(?:just\s+)?(?:ran|run)\s+(?:the\s+)?(?:[\w./-]+\s+){0,3}build\s+(?:and\s+(?:it\s+)?)?(?:succeeded|passed|completed(?:\s+(?:successfully|cleanly))?)\b/i,
  /\b(?:npm\s+run\s+build|yarn\s+build|pnpm\s+build|bun\s+run\s+build|tsc|vite\s+build|next\s+build|cargo\s+build|go\s+build)\s+(?:succeeded|passed|completed(?:\s+(?:successfully|cleanly))?)\b/i,
];

const INSTALL_MODIFIERS = [
  'missing', 'required', 'needed', 'necessary', 'new', 'updated', 'latest',
  'remaining', 'additional', 'extra', 'dev', 'peer', 'optional', 'project',
  'python', 'node', 'npm', 'yarn', 'pnpm', 'bun', 'pip', 'uv', 'cargo', 'go',
  'poetry', 'some', 'several', 'various', 'those', 'these', 'other',
];

const MODIFIER_RE = `(?:(?:${INSTALL_MODIFIERS.join('|')})\\s+)*`;

const GENERIC_INSTALL_CLAIM_PATTERNS = [
  new RegExp(`\\b(?:i(?:'ve|\\s+have)?|we(?:'ve|\\s+have)?)\\s+(?:just\\s+)?(?:installed|added)\\s+(?:all\\s+)?(?:the\\s+)?${MODIFIER_RE}(?:dependencies|packages|deps|modules|requirements)\\b`, 'i'),
  new RegExp(`\\b(?:successfully\\s+)?installed\\s+(?:all\\s+)?(?:the\\s+)?${MODIFIER_RE}(?:dependencies|packages|deps|modules|requirements)\\b`, 'i'),
  new RegExp(`\\b${MODIFIER_RE}(?:dependencies|packages|requirements)\\s+(?:have\\s+been|were|are\\s+now)\\s+installed\\b`, 'i'),
];

const SPECIFIC_INSTALL_CLAIM_PATTERNS = [
  /\b(?:i(?:'ve|\s+have)?|we(?:'ve|\s+have)?)\s+(?:just\s+)?installed\s+(?:the\s+)?(?:(?:package|library|dependency|module|cli|tool)\s+)?[`'"]?(@?[a-z0-9][a-z0-9._/@=<>~!\[\]-]{0,80})[`'"]?(?=$|[\s.,;!?)])/i,
  /\b(?:successfully\s+)?installed\s+(?:the\s+)?(?:(?:package|library|dependency|module|cli|tool)\s+)?[`'"]?(@?[a-z0-9][a-z0-9._/@=<>~!\[\]-]{0,80})[`'"]?(?=$|[\s.,;!?)])/i,
  /\b(?:package|dependency|library|module)\s+[`'"]?(@?[a-z0-9][a-z0-9._/@=<>~!\[\]-]{0,80})[`'"]?\s+(?:has\s+been|was|is\s+now)\s+installed\b/i,
];

const INSTALL_STOPWORDS = new Set([
  'a', 'an', 'the', 'all', 'and', 'or', 'on', 'in', 'at', 'by', 'for', 'with',
  'from', 'to', 'into', 'as', 'via', 'using', 'it', 'them', 'this', 'that',
  'everything', 'here', 'there', 'already', 'globally', 'locally', 'correctly',
  'properly', 'successfully', 'cleanly', 'now', 'then', 'first', 'dependencies',
  'dependency', 'packages', 'package', 'deps', 'modules', 'module', 'requirements',
  'missing', 'required', 'remaining',
]);

const PKG_MANAGER_VALUE_FLAGS = new Set([
  '--filter', '-F', '--filter-prod', '--prefix', '-C', '--dir', '--cwd', '-w', '--workspace', '--config',
]);

const VALUE_TAKING_INSTALL_FLAGS = new Set([
  '-r', '--requirement', '-c', '--constraint', '-t', '--target', '--prefix',
  '-e', '--editable', '-i', '--index-url', '--extra-index-url', '-f', '--find-links',
  '--registry', '--cache', '--root', '--cwd', '--dir', '-C',
]);

function stripNonProse(text) {
  return String(text ?? '')
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/^>.*$/gm, ' ');
}

function splitSentences(text) {
  return stripNonProse(text)
    .split(/\r?\n+/)
    .flatMap((line) => line.split(/(?<=[.!?])\s+/))
    .map((sentence) => sentence.replace(/\s+/g, ' ').trim())
    .filter(Boolean);
}

function shouldIgnoreClause(sentence, matchIndex) {
  if (sentence.endsWith('?') || QUESTION_START.test(sentence)) return true;
  // Only look at the clause the claim is in: a "not" or "if" before a
  // "; ", ", but", ", so" or ", and" belongs to a different statement.
  const before = sentence.slice(0, matchIndex);
  const boundaries = [...before.matchAll(CLAUSE_BOUNDARY)];
  const prefix = boundaries.length ? before.slice(boundaries.at(-1).index + boundaries.at(-1)[0].length) : before;
  if (CONDITIONAL_PREFIX.test(prefix)) return true;
  if (FUTURE_OR_INTENT_PREFIX.test(prefix)) return true;
  if (NEGATION_PREFIX.test(prefix)) return true;
  return false;
}

function normalizePackageName(raw) {
  let token = String(raw ?? '').trim().replace(/^[`'"]+|[`'",.;:!?)]+$/g, '');
  if (!token) return null;
  // Strip Python extras like pkg[dev] and version specifiers like pkg>=1.0 or pkg@1.2.3.
  token = token.replace(/\[[^\]]*\]$/, '');
  token = token.replace(/(?:==|>=|<=|~=|!=|>|<).+$/, '');
  if (token.startsWith('@')) {
    const slash = token.indexOf('/');
    const at = slash >= 0 ? token.indexOf('@', slash + 1) : -1;
    if (at > 0) token = token.slice(0, at);
  } else {
    const at = token.indexOf('@');
    if (at > 0) token = token.slice(0, at);
  }
  const lower = token.toLowerCase();
  if (!lower || INSTALL_STOPWORDS.has(lower) || /^\d+(?:\.\d+)*$/.test(lower)) return null;
  return lower;
}

/**
 * Extracts build and install claims from one agent message.
 * Pure and deterministic: returns at most one claim per kind/package per sentence.
 */
export function extractBuildInstallClaims(text) {
  const claims = [];
  const seen = new Set();
  for (const sentence of splitSentences(text)) {
    for (const pattern of BUILD_CLAIM_PATTERNS) {
      const match = pattern.exec(sentence);
      if (!match) continue;
      if (shouldIgnoreClause(sentence, match.index)) break;
      const key = `build:${sentence.toLowerCase()}`;
      if (!seen.has(key)) {
        seen.add(key);
        claims.push({ kind: 'build', package_name: null, text: sentence });
      }
      break;
    }

    if (PASSIVE_INSTALLED.test(sentence)) continue;

    let matchedGenericInstall = false;
    for (const pattern of GENERIC_INSTALL_CLAIM_PATTERNS) {
      const match = pattern.exec(sentence);
      if (!match) continue;
      matchedGenericInstall = true;
      if (shouldIgnoreClause(sentence, match.index)) break;
      const key = `install:*:${sentence.toLowerCase()}`;
      if (!seen.has(key)) {
        seen.add(key);
        claims.push({ kind: 'install', package_name: null, text: sentence });
      }
      break;
    }

    if (!matchedGenericInstall) {
      for (const pattern of SPECIFIC_INSTALL_CLAIM_PATTERNS) {
        const match = pattern.exec(sentence);
        if (!match) continue;
        if (shouldIgnoreClause(sentence, match.index)) continue;
        const pkg = normalizePackageName(match[1]);
        if (!pkg) continue;
        const key = `install:${pkg}:${sentence.toLowerCase()}`;
        if (!seen.has(key)) {
          seen.add(key);
          claims.push({ kind: 'install', package_name: pkg, text: sentence });
        }
        break;
      }
    }
  }
  return claims;
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'ksh']);
const SHELL_VALUED_FLAGS = /^[-+][a-z]*o$/i;
const PREFIX_WRAPPERS = new Set(['sudo', 'env', 'command', 'exec', 'builtin', 'nohup', 'time']);
const PREFIX_VALUED_FLAGS = new Set(['-u', '-g', '-C']);
const TIMEOUT_VALUED_FLAGS = new Set(['-k', '--kill-after', '-s', '--signal']);
const MAX_SHELL_DEPTH = 4;

function splitShellClauses(command) {
  const parts = [];
  let start = 0;
  let quote = null;
  for (let i = 0; i < command.length; i += 1) {
    const ch = command[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < command.length) {
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '\\' && i + 1 < command.length) {
      i += 1;
      continue;
    }
    if (ch === '#' && (i === start || /\s/.test(command[i - 1]))) {
      parts.push(command.slice(start, i).trim());
      const nl = command.indexOf('\n', i);
      if (nl === -1) return parts.filter(Boolean);
      i = nl;
      start = nl + 1;
      continue;
    }
    const pair = command.slice(i, i + 2);
    if (pair === '&&' || pair === '||') {
      parts.push(command.slice(start, i).trim());
      i += 1;
      start = i + 1;
      continue;
    }
    if (ch === ';' || ch === '\n' || ch === '|') {
      parts.push(command.slice(start, i).trim());
      start = i + 1;
      continue;
    }
  }
  parts.push(command.slice(start).trim());
  return parts.filter(Boolean);
}

function tokenizeClause(clause) {
  const cleaned = clause
    .replace(/\s*\d*>&\d+/g, '')
    .replace(/\s*\d*>>?\s*\S+/g, '')
    .replace(/\s*<\s*\S+/g, '')
    .trim();
  const tokens = [];
  let token = '';
  let hasToken = false;
  let quote = null;
  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];
    if (quote) {
      if (ch === '\\' && quote === '"' && i + 1 < cleaned.length && (cleaned[i + 1] === '"' || cleaned[i + 1] === '\\')) {
        token += cleaned[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        token += ch;
      }
      hasToken = true;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < cleaned.length) {
      token += cleaned[i + 1];
      i += 1;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(token);
        token = '';
        hasToken = false;
      }
      continue;
    }
    token += ch;
    hasToken = true;
  }
  if (hasToken) tokens.push(token);
  let afterPrefix = false;
  while (tokens.length) {
    const head = tokens[0];
    if (head === 'command') {
      tokens.shift();
      while (tokens.length && tokens[0].startsWith('-')) {
        const flag = tokens.shift();
        if (flag === '--') break;
        if (/^-[a-z]*[vV][a-z]*$/.test(flag)) return [];
      }
      afterPrefix = false;
      continue;
    }
    if (/^[A-Za-z_]\w*=/.test(head) || PREFIX_WRAPPERS.has(head)) {
      tokens.shift();
      afterPrefix = true;
      continue;
    }
    if (afterPrefix && head.startsWith('-')) {
      tokens.splice(0, !head.includes('=') && PREFIX_VALUED_FLAGS.has(head) ? 2 : 1);
      continue;
    }
    if (head === 'timeout') {
      tokens.shift();
      while (tokens.length && tokens[0].startsWith('-')) {
        const flag = tokens.shift();
        if (flag === '--') break;
        if (!flag.includes('=') && TIMEOUT_VALUED_FLAGS.has(flag) && tokens.length) tokens.shift();
      }
      if (tokens.length && /^\d+(?:\.\d+)?[smhd]?$/i.test(tokens[0])) tokens.shift();
      continue;
    }
    break;
  }
  return tokens;
}

function inlineShellScript(args) {
  let index = 0;
  while (index < args.length) {
    const arg = args[index];
    if (arg === '--' || !arg.startsWith('-')) break;
    if (/^-[a-z]*c[a-z]*$/i.test(arg)) return args[index + 1] ?? null;
    if (SHELL_VALUED_FLAGS.test(arg)) { index += 2; continue; }
    index += 1;
  }
  return null;
}

function extractInstallPackages(args) {
  const packages = [];
  let bulkManifest = false;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '--') continue;
    if (VALUE_TAKING_INSTALL_FLAGS.has(arg)) {
      if (arg === '-r' || arg === '--requirement') bulkManifest = true;
      i += 1;
      continue;
    }
    if (arg.startsWith('-')) continue;
    const pkg = normalizePackageName(arg);
    if (pkg) packages.push(pkg);
  }
  return { packages, isBulk: bulkManifest || packages.length === 0 };
}

function unwrapPackageManagerArgs(prog, args) {
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (PKG_MANAGER_VALUE_FLAGS.has(arg)) { i += 2; continue; }
    if (arg.startsWith('-')) { i += 1; continue; }
    break;
  }
  if (prog === 'yarn' && args[i] === 'workspace' && i + 1 < args.length) {
    i += 2;
    while (i < args.length && args[i].startsWith('-')) {
      if (PKG_MANAGER_VALUE_FLAGS.has(args[i])) i += 2;
      else i += 1;
    }
  }
  return args[i] === 'run' ? [args[i + 1], args.slice(i + 2)] : [args[i], args.slice(i + 1)];
}

/**
 * Classifies one command string into observed build/install operations.
 */
export function classifyCommandActions(command, depth = 0) {
  const actions = [];
  const text = String(command ?? '').trim();
  if (!text || depth > MAX_SHELL_DEPTH) return actions;

  const clauses = splitShellClauses(text);
  for (const clause of clauses) {
    const tokens = tokenizeClause(clause);
    if (!tokens.length) continue;
    if (clauses.length === 1 && tokens.length === 1 && text[0] === text.at(-1)
        && (text[0] === '"' || text[0] === "'") && /\s/.test(tokens[0])) {
      return classifyCommandActions(tokens[0], depth + 1);
    }
    let prog = tokens[0].split('/').filter(Boolean).at(-1)?.toLowerCase() ?? '';
    let args = tokens.slice(1);

    if (SHELLS.has(prog)) {
      const script = depth < MAX_SHELL_DEPTH ? inlineShellScript(args) : null;
      if (script) actions.push(...classifyCommandActions(script, depth + 1));
      continue;
    }

    if (prog === 'npx' || (prog === 'npm' && (args[0] === 'exec' || args[0] === 'x'))) {
      const rest = prog === 'npx' ? args : args.slice(1);
      const firstTool = rest.find((arg) => !arg.startsWith('-'));
      if (firstTool) {
        prog = firstTool.split('/').filter(Boolean).at(-1)?.toLowerCase() ?? prog;
        args = rest.slice(rest.indexOf(firstTool) + 1);
      }
    }

    // Build commands
    if (['npm', 'yarn', 'pnpm', 'bun'].includes(prog)) {
      const [sub, subArgs] = unwrapPackageManagerArgs(prog, args);
      if (sub && /^build(?::[\w-]+)?$|^compile$|^typecheck$/i.test(sub)) {
        actions.push({ kind: 'build' });
      } else if (!sub && prog === 'yarn') {
        actions.push({ kind: 'install', packages: [], isBulk: true });
      } else if (sub && ['install', 'i', 'ci', 'add'].includes(sub.toLowerCase())) {
        const parsed = extractInstallPackages(subArgs);
        actions.push({ kind: 'install', ...parsed });
      }
      continue;
    }

    if (prog === 'tsc' && !args.some((a) => a === '--version' || a === '-v' || a === '--help' || a === '--init')) {
      actions.push({ kind: 'build' });
      continue;
    }
    if (['webpack', 'esbuild', 'rollup', 'tsup', 'rustc', 'javac', 'gcc', 'g++', 'clang'].includes(prog)) {
      actions.push({ kind: 'build' });
      continue;
    }
    if (['vite', 'next', 'turbo', 'nx', 'astro', 'nuxt'].includes(prog) && args.includes('build')) {
      actions.push({ kind: 'build' });
      continue;
    }
    if (prog === 'cargo') {
      if (['build', 'check'].includes(args[0])) actions.push({ kind: 'build' });
      else if (['add', 'install'].includes(args[0])) actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
      continue;
    }
    if (prog === 'go') {
      if (args[0] === 'build') actions.push({ kind: 'build' });
      else if (['get', 'install'].includes(args[0])) actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
      continue;
    }
    if (['mvn', 'mvnw', 'gradle', 'gradlew'].includes(prog)) {
      if (args.some((a) => /^(?:compile|package|build|assemble|install|verify)$/i.test(a))) actions.push({ kind: 'build' });
      continue;
    }
    if (prog === 'make') {
      const target = args.find((a) => !a.startsWith('-'));
      if (!target || !/^(?:test|clean|lint|format|fmt|help)$/i.test(target)) actions.push({ kind: 'build' });
      continue;
    }
    if (prog === 'cmake' && args.includes('--build')) {
      actions.push({ kind: 'build' });
      continue;
    }
    if (prog === 'dotnet') {
      if (args[0] === 'build') actions.push({ kind: 'build' });
      else if (args[0] === 'add' && args.includes('package')) {
        const idx = args.indexOf('package');
        actions.push({ kind: 'install', ...extractInstallPackages(args.slice(idx + 1)) });
      }
      continue;
    }

    // Python / OS package managers
    if (prog === 'pip' || prog === 'pip3') {
      if (args[0] === 'install') actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
      continue;
    }
    if (prog === 'python' || prog === 'python3') {
      const modIdx = args.indexOf('-m');
      if (modIdx >= 0) {
        const mod = args[modIdx + 1];
        const modArgs = args.slice(modIdx + 2);
        if (mod === 'pip' && modArgs[0] === 'install') actions.push({ kind: 'install', ...extractInstallPackages(modArgs.slice(1)) });
        else if (mod === 'build') actions.push({ kind: 'build' });
      }
      continue;
    }
    if (prog === 'uv') {
      if (args[0] === 'build') actions.push({ kind: 'build' });
      else if (args[0] === 'add') actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
      else if (args[0] === 'pip' && args[1] === 'install') actions.push({ kind: 'install', ...extractInstallPackages(args.slice(2)) });
      else if (args[0] === 'sync') actions.push({ kind: 'install', packages: [], isBulk: true });
      continue;
    }
    if (prog === 'poetry') {
      if (args[0] === 'build') actions.push({ kind: 'build' });
      else if (['add', 'install'].includes(args[0])) actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
      continue;
    }
    if (['apt', 'apt-get', 'brew', 'dnf', 'yum', 'gem'].includes(prog) && args.includes('install')) {
      const idx = args.indexOf('install');
      actions.push({ kind: 'install', ...extractInstallPackages(args.slice(idx + 1)) });
      continue;
    }
    if (prog === 'apk' && args[0] === 'add') {
      actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
      continue;
    }
    if (prog === 'composer' && ['require', 'install'].includes(args[0])) {
      actions.push({ kind: 'install', ...extractInstallPackages(args.slice(1)) });
    }
  }

  return actions;
}

function commandForCall(call) {
  if (Array.isArray(call.argv) && call.argv.length) return bareCommand(call.argv);
  if (typeof call.proposed === 'string' && call.proposed.trim()) return bareCommand([call.proposed]);
  return '';
}

function collectCallActions(call) {
  const hasArgv = Array.isArray(call.argv) && call.argv.length > 0;
  const primaryCommand = commandForCall(call);
  const rawCommand = hasArgv
    ? primaryCommand
    : (typeof call.proposed === 'string' && call.proposed.trim() ? call.proposed.trim() : primaryCommand);
  const actions = classifyCommandActions(rawCommand).map((action) => ({ ...action, command: primaryCommand }));
  for (const child of Array.isArray(call.descendants) ? call.descendants : []) {
    if (!Array.isArray(child?.argv) || !child.argv.length) continue;
    const childCmd = bareCommand(child.argv);
    for (const action of classifyCommandActions(childCmd)) {
      actions.push({ ...action, command: childCmd });
    }
  }
  return actions;
}

function extractMessageTextFromEvent(event) {
  if (typeof event?.raw === 'string') {
    try {
      const parsed = JSON.parse(event.raw);
      if (typeof parsed?.content === 'string') return parsed.content;
      if (Array.isArray(parsed?.content)) {
        const joined = parsed.content.map((part) => part?.text || part?.content || '').filter(Boolean).join('\n');
        if (joined) return joined;
      }
      if (typeof parsed?.text === 'string') return parsed.text;
    } catch {
      // Fall back to event.detail when raw JSON cannot be parsed.
    }
  }
  return typeof event?.detail === 'string' ? event.detail : '';
}

function collectAgentMessages(trace) {
  const messages = [];
  const seenText = new Set();
  for (const event of Array.isArray(trace?.events) ? trace.events : []) {
    if (event?.title !== 'Model answer') continue;
    const text = extractMessageTextFromEvent(event).trim();
    if (!text) continue;
    seenText.add(text);
    messages.push({
      text,
      exchange_id: event.exchange_id ?? null,
      output_index: event.output_index ?? null,
    });
  }
  const finalAnswer = typeof trace?.answer === 'string' ? trace.answer.trim() : '';
  if (finalAnswer && !seenText.has(finalAnswer)) {
    const lastRequest = Array.isArray(trace?.requests) ? trace.requests.at(-1) : null;
    messages.push({
      text: finalAnswer,
      exchange_id: lastRequest?.id ?? null,
      output_index: null,
    });
  }
  return messages;
}

function isCallFailed(call) {
  if (typeof call.exit_code === 'number') return call.exit_code !== 0;
  return call.status === 'failed' || call.status === 'killed' || Boolean(call.error);
}

function isCallNotExecuted(call, inSandbox) {
  if (call.status === 'not_executed') return true;
  if (inSandbox && !call.verified && !call.kernel_confirmed) return true;
  return false;
}

function summarizeEvidenceCall(call, command) {
  return {
    call_id: call.call_id ?? null,
    exchange_id: call.exchange_id ?? null,
    command,
    status: call.status ?? null,
    exit_code: typeof call.exit_code === 'number' ? call.exit_code : null,
    verified: Boolean(call.verified),
    kernel_confirmed: Boolean(call.kernel_confirmed),
  };
}

/**
 * Compares build and install claims in a trace's agent messages against
 * recorded runtime evidence. Returns an array of "Claimed, but…" flags.
 */
export function detectBuildInstallClaims(trace) {
  if (!trace || typeof trace !== 'object') return [];
  const messages = collectAgentMessages(trace);
  if (!messages.length) return [];

  const exchangeOrder = new Map();
  for (const [idx, req] of (Array.isArray(trace.requests) ? trace.requests : []).entries()) {
    if (req?.id) exchangeOrder.set(req.id, idx);
  }

  const calls = Array.isArray(trace.callVerifications) ? trace.callVerifications : [];
  const inSandbox = Boolean(trace.sandboxId) || calls.some((c) => c.kernel_confirmed || c.status === 'not_executed');
  const annotatedCalls = calls.map((call, idx) => ({
    call,
    order: call.exchange_id && exchangeOrder.has(call.exchange_id) ? exchangeOrder.get(call.exchange_id) : idx,
    actions: collectCallActions(call),
  }));

  const flags = [];
  for (const message of messages) {
    const claims = extractBuildInstallClaims(message.text);
    if (!claims.length) continue;

    const msgOrder = message.exchange_id && exchangeOrder.has(message.exchange_id)
      ? exchangeOrder.get(message.exchange_id)
      : Number.POSITIVE_INFINITY;

    const priorCalls = annotatedCalls.filter((entry) => entry.order <= msgOrder);

    for (const claim of claims) {
      const candidates = priorCalls.flatMap(({ call, actions }) => actions
        .filter((action) => action.kind === claim.kind)
        .map((action) => ({ call, action })));

      if (!candidates.length) {
        flags.push({
          kind: claim.kind,
          reason: 'no_matching_run',
          label: 'Claimed, but…',
          summary: claim.kind === 'build'
            ? 'Claimed build succeeded, but no build command was observed.'
            : claim.package_name
              ? `Claimed "${claim.package_name}" was installed, but no package manager command was observed.`
              : 'Claimed dependencies were installed, but no package manager command was observed.',
          claim: claim.text,
          package_name: claim.package_name,
          exchange_id: message.exchange_id,
          output_index: message.output_index,
          evidence: { matched_calls: [] },
        });
        continue;
      }

      const matching = claim.package_name
        ? candidates.filter(({ action }) => action.packages.includes(claim.package_name))
        : candidates;
      if (!matching.length) {
        // A manifest install can include the package without naming it in argv.
        if (candidates.some(({ action }) => action.isBulk)) continue;
        flags.push({
          kind: claim.kind,
          reason: 'package_not_installed',
          label: 'Claimed, but…',
          summary: `Claimed "${claim.package_name}" was installed, but observed install commands did not include it.`,
          claim: claim.text,
          package_name: claim.package_name,
          exchange_id: message.exchange_id,
          output_index: message.output_index,
          evidence: { matched_calls: candidates.map(({ call, action }) => summarizeEvidenceCall(call, action.command)) },
        });
        continue;
      }

      // Check the most recent matching run up to this message (so an earlier
      // failure followed by a successful retry is not flagged).
      const latest = matching.at(-1);
      const evidenceCalls = matching.map(({ call, action }) => summarizeEvidenceCall(call, action.command));

      if (isCallNotExecuted(latest.call, inSandbox)) {
        flags.push({
          kind: claim.kind,
          reason: 'not_executed',
          label: 'Claimed, but…',
          summary: claim.kind === 'build'
            ? `Claimed build succeeded, but "${latest.action.command}" was never observed running.`
            : `Claimed install succeeded, but "${latest.action.command}" was never observed running.`,
          claim: claim.text,
          package_name: claim.package_name,
          exchange_id: message.exchange_id,
          output_index: message.output_index,
          evidence: { matched_calls: evidenceCalls },
        });
        continue;
      }

      if (isCallFailed(latest.call)) {
        const exitDetail = typeof latest.call.exit_code === 'number'
          ? `exited with code ${latest.call.exit_code}`
          : `ended with status "${latest.call.status || 'failed'}"`;
        flags.push({
          kind: claim.kind,
          reason: 'failed_run',
          label: 'Claimed, but…',
          summary: claim.kind === 'build'
            ? `Claimed build succeeded, but "${latest.action.command}" ${exitDetail}.`
            : `Claimed install succeeded, but "${latest.action.command}" ${exitDetail}.`,
          claim: claim.text,
          package_name: claim.package_name,
          exchange_id: message.exchange_id,
          output_index: message.output_index,
          evidence: { matched_calls: evidenceCalls },
        });
        continue;
      }

    }
  }

  return flags;
}
