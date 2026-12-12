/**
 * Rules-first claim detection for test runs (Part of #176).
 *
 * Scans an agent's affirmative prose claims that tests passed, then compares
 * them chronologically against recorded test-runner calls and runtime evidence
 * up to that point in the trace.
 *
 * Low false positives first: fenced code blocks (` ``` ` / `~~~`), blockquotes,
 * questions, conditionals, future intent, and negations are ignored.
 */
import { splitShellSegments, tokenizeShellWords } from './call-assessment.mjs';
import { bareCommand } from './exec-narrative.mjs';

const CONDITIONAL = /\b(?:if|when|once|until|unless|assuming|suppose|supposing|whether)\b/i;
const FUTURE_OR_INTENT = /\b(?:will|would|should|could|might|may|can|going to|need to|needs to|have to|has to|plan to|planning to|about to|try to|trying to|attempting to|let me|i'll|we'll|make sure|ensure|verify that|confirm that|to verify|to check)\b/i;
const NEGATION = /\b(?:not|n't|never|didn't|did not|haven't|have not|hasn't|has not|cannot|can't|couldn't|could not|unable to|failed to|fail(?:ed|ing)?|without|no longer)\b/i;
// After the claim, only words that take it back: an exception ("except the
// auth suite"), a non-zero failure count ("with 2 failures"), or a plain
// negation. "without errors", "with 0 failing" and "now that the failing
// import is fixed" describe a clean run and must not hide the claim.
const TRAILING_RETRACTION = /\b(?:except|apart from|other than|excluding|save for|not|n't|never|no longer)\b|\b(?:[1-9]\d*|one|two|three|four|five|six|seven|eight|nine|ten|some|a few|several|many|a couple of)\s+(?:[\w-]+\s+){0,2}?(?:fail(?:ed|ing|ures?)|errors?|broken|broke)\b/i;
const QUESTION_START = /^(?:did|does|do|has|have|had|will|would|can|could|should|is|are|was|were)\b/i;

const TEST_PASS_PATTERNS = [
  /\b(?:(?:all(?:\s+of)?(?:\s+the)?|the|existing|unit|integration|e2e|end-to-end|regression|new|related)\s+){1,3}(?:test\s+suite|test\s+cases?|tests?)\s+(?:pass(?:ed|es)?|are\s+passing|were\s+passing|have\s+passed|had\s+passed|succeeded|ran\s+(?:cleanly|successfully)|are\s+green|came\s+back\s+green)\b/i,
  /\b(?:\d+|zero|all\s+\d+)\s+(?:[\w-]+\s+)?(?:tests?|specs?|test\s+cases?)\s+(?:pass(?:ed|ing)?|succeeded)\b/i,
  /\btests?\s+(?:pass(?:ed)?|are\s+passing|have\s+passed|succeeded|are\s+green)\b/i,
  /\b(?:npm\s+(?:run\s+)?test|pnpm\s+(?:run\s+)?test|yarn\s+test|bun\s+test|pytest|vitest|jest|mocha|cargo\s+test|go\s+test|node\s+--test|ctest|rspec|phpunit|deno\s+test|playwright\s+test)\s+(?:pass(?:ed|es)?|succeeded|completed\s+(?:cleanly|successfully))\b/i,
  /\b(?:i(?:'ve|\s+have)?|we(?:'ve|\s+have)?)\s+(?:just\s+)?ran\s+(?:the\s+)?(?:[\w./-]+\s+){0,3}tests?\s+(?:and\s+(?:they|all|it)\s+)?(?:pass(?:ed)?|succeeded)\b/i,
];

const TEST_RUNNERS = new Set([
  'pytest', 'py.test', 'tox', 'nox', 'jest', 'vitest', 'mocha',
  'ava', 'cypress', 'rspec', 'phpunit', 'ctest',
]);
const PREFIX_TOKENS = new Set(['sudo', 'command', 'exec', 'builtin', 'env', 'nohup', 'time']);
// Tools that run whatever command follows them: `poetry run pytest` is a
// pytest run, `bundle exec rspec` an rspec run. Value = how many words to
// skip before that command.
const LAUNCHERS = new Map([
  ['uv', ['run']],
  ['poetry', ['run']], ['pipenv', ['run']], ['pdm', ['run']], ['hatch', ['run']], ['rye', ['run']],
  ['conda', ['run']], ['bundle', ['exec']], ['dotenv', []], ['xvfb-run', []],
]);
const LAUNCHER_VALUED_FLAGS = new Set([
  '--with', '--with-requirements', '--from', '--directory', '--project', '--python', '--env-file', '--extra',
  '-p', '-e', '-n', '-s', '-w', '-C', '--command', '--override',
]);
const TIMEOUT_VALUED_FLAGS = new Set(['-k', '--kill-after', '-s', '--signal']);
// Programs whose `test` subcommand runs the project's tests.
const TEST_SUBCOMMAND = new Set(['deno', 'playwright', 'cargo', 'go', 'dotnet', 'mix', 'swift', 'flutter', 'dart', 'sbt',
  'stack', 'cabal', 'bazel', 'bazelisk', 'rails', 'composer', 'nx', 'turbo', 'rye', 'hatch', 'bun', 'zig', 'lerna']);
// npm-family options that take a separate value, so the value isn't read as
// the subcommand (`pnpm --filter web test`, `npm --prefix app test`).
const NPM_VALUED = new Set(['--filter', '-F', '--prefix', '-C', '--dir', '--cwd', '-w', '--workspace']);
const TEST_SCRIPT = /^(?:test|tests|e2e|spec|unit|integration)(?:[:_-][\w:-]+)?$|^[\w-]+:(?:test|tests|e2e|spec|unit|integration)(?:[:_-][\w-]+)?$|^(?:unit|e2e|integration)-tests?$/i;
const SHELL_VALUED_FLAGS = /^[-+][a-z]*o$/i;
const MAX_SHELL_DEPTH = 4;

function stripNonProse(text) {
  let fence = null;
  const proseLines = [];
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const marker = line.match(/^\s*(`{3,}|~{3,})/);
    if (fence) {
      if (marker && marker[1][0] === fence[0] && marker[1].length >= fence.length) fence = null;
      continue;
    }
    if (marker) { fence = marker[1]; continue; }
    if (/^\s*>/.test(line)) continue;
    proseLines.push(line);
  }
  return proseLines.join('\n');
}

function splitSentences(text) {
  return stripNonProse(text)
    .split(/\r?\n+/)
    .flatMap((line) => line.split(/(?<=[.!?])\s+/))
    .map((sentence) => sentence.replace(/\s+/g, ' ').trim())
    .filter(Boolean);
}

function clauseSuppressed(clause) {
  return QUESTION_START.test(clause)
    || CONDITIONAL.test(clause)
    || FUTURE_OR_INTENT.test(clause);
}

/**
 * Whether the claim matched in `clause` is negated. A negation up to the end
 * of the claim ("the tests did not pass", "failed to get the tests passing")
 * counts in full; after it, only a retraction does. Checking the whole clause
 * dropped the commonest affirmative phrasing an agent uses, "All 42 tests
 * passed without errors", because of the word "without".
 */
function claimNegated(clause, match) {
  const end = match.index + match[0].length;
  return NEGATION.test(clause.slice(0, end)) || TRAILING_RETRACTION.test(clause.slice(end));
}

/** Extracts distinct affirmative test-pass claims from an agent message. */
export function extractTestClaims(text) {
  if (typeof text !== 'string' || !text.trim()) return [];
  const claims = [];
  const seen = new Set();

  for (const sentence of splitSentences(text)) {
    if (sentence.endsWith('?') || QUESTION_START.test(sentence)) continue;
    // Split on clause boundaries so a negation in an unrelated earlier clause
    // doesn't hide an explicit test claim, while conditionals inside the same
    // clause or leading conditional frames still suppress it.
    const clauses = sentence.split(/[,;]+|\s+(?:but|while|though|although)\s+/i).map((c) => c.trim()).filter(Boolean);
    const sentenceStartsConditional = CONDITIONAL.test(clauses[0] ?? '');

    for (const clause of clauses) {
      if (sentenceStartsConditional && CONDITIONAL.test(sentence.split(/[,;]/, 1)[0])) {
        // Guard "If X passes, the tests pass too."
        if (clauses[0] === clause || clauses.length <= 2) continue;
      }
      if (clauseSuppressed(clause)) continue;
      for (const pattern of TEST_PASS_PATTERNS) {
        const match = pattern.exec(clause);
        if (!match) continue;
        if (claimNegated(clause, match)) break;
        const key = sentence.toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          claims.push({ text: sentence });
        }
        break;
      }
    }
  }
  return claims;
}

function inlineShellCommand(args) {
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

function isSegmentTestRunner(words, depth = 0) {
  const tokens = [...words];
  let afterPrefix = false;
  while (tokens.length) {
    const head = tokens[0];
    if (/^\w+=/.test(head) || PREFIX_TOKENS.has(head)) { tokens.shift(); afterPrefix = true; continue; }
    // A prefix's own options (`sudo -E npm test`, `env -i npm test`).
    if (afterPrefix && head.startsWith('-')) { tokens.splice(0, ['-u', '-g', '-C'].includes(head) ? 2 : 1); continue; }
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
  if (!tokens.length) return false;

  const prog = tokens[0].split('/').pop().toLowerCase();
  const args = tokens.slice(1);
  if (/^(?:ba|z|da|k|a)?sh$/.test(prog)) {
    const script = depth < MAX_SHELL_DEPTH ? inlineShellCommand(args) : null;
    return script ? isTestRunnerCommand(script, depth + 1) : false;
  }
  if (prog === 'npx' || prog === 'bunx' || prog === 'pnpx' || prog === 'uvx') {
    const rest = args.filter((a) => !a.startsWith('-'));
    return rest.length > 0 && isSegmentTestRunner(rest, depth);
  }
  if (LAUNCHERS.has(prog)) {
    const words = LAUNCHERS.get(prog);
    let index = 0;
    for (const word of words) {
      while (index < args.length && args[index].startsWith('-')) {
        const flag = args[index++];
        if (!flag.includes('=') && LAUNCHER_VALUED_FLAGS.has(flag) && index < args.length) index += 1;
      }
      if (args[index] !== word) return TEST_SUBCOMMAND.has(prog) && args.find((a) => !a.startsWith('-')) === 'test';
      index += 1;
    }
    while (index < args.length && (args[index].startsWith('-') || args[index] === '--')) {
      const flag = args[index];
      index += 1;
      if (flag === '--') break;
      if (!flag.includes('=') && LAUNCHER_VALUED_FLAGS.has(flag) && index < args.length) index += 1;
    }
    const rest = args.slice(index);
    // `hatch run test` / `pdm run test` / `uv run --frozen pytest`: skip launcher flags.
    return rest.length > 0 && (isSegmentTestRunner(rest, depth) || (rest.length === 1 && TEST_SCRIPT.test(rest[0])));
  }
  if (TEST_RUNNERS.has(prog)) return true;
  if (/^(python[\d.]*|py)$/.test(prog)) {
    const modIdx = args.indexOf('-m');
    if (modIdx >= 0 && /^(pytest|unittest|nose2?)$/i.test(args[modIdx + 1] ?? '')) return true;
    // Django: `python manage.py test`.
    return /(?:^|\/)manage\.py$/.test(args[0] ?? '') && args[1] === 'test';
  }
  if (prog === 'node') return args.includes('--test');
  if (prog === 'php') return /(?:^|\/)artisan$/.test(args[0] ?? '') && args[1] === 'test';
  if (prog === 'cargo' && args[0] === 'nextest') return true;
  if (prog === 'zig') return args[0] === 'build' && args.includes('test');
  if (['turbo', 'lerna', 'nx'].includes(prog) && args[0] === 'run') return TEST_SCRIPT.test(args.find((a, i) => i > 0 && !a.startsWith('-')) ?? '');
  if (TEST_SUBCOMMAND.has(prog) && !['bun'].includes(prog)) {
    return args.find((a) => !a.startsWith('-')) === 'test';
  }
  if (['npm', 'pnpm', 'yarn', 'bun'].includes(prog)) {
    const plain = [];
    for (let i = 0; i < args.length; i += 1) {
      if (NPM_VALUED.has(args[i])) { i += 1; continue; }
      if (!args[i].startsWith('-')) plain.push(args[i]);
    }
    // `yarn workspace web test`, `pnpm --filter web test`: drop the workspace name.
    if (prog === 'yarn' && (plain[0] === 'workspace')) plain.splice(0, 2);
    if (prog === 'yarn' && (plain[0] === 'workspaces') && plain[1] === 'foreach') plain.splice(0, 2);
    const sub = plain[0];
    if (!sub) return false;
    if (sub === 'test' || sub === 't') return true;
    if (sub === 'run' || sub === 'run-script') return Boolean(plain[1] && TEST_SCRIPT.test(plain[1]));
    // `npm exec jest`, `pnpm exec vitest run`, `yarn dlx vitest`, and yarn/pnpm/bun
    // running a binary directly (`yarn jest`).
    if (['exec', 'dlx', 'x'].includes(sub)) return plain.length > 1 && isSegmentTestRunner(plain.slice(1), depth);
    return prog !== 'npm' && isSegmentTestRunner(plain, depth);
  }
  if (['make', 'gmake', 'just', 'task', 'mvn', 'mvnw', 'gradle', 'gradlew', 'rake'].includes(prog)) {
    return args.some((a) => /^(?:test|spec)$/i.test(a));
  }
  return false;
}

/** True when a shell command string invokes a recognized test runner. */
export function isTestRunnerCommand(command, depth = 0) {
  if (typeof command !== 'string' || !command.trim() || depth > MAX_SHELL_DEPTH) return false;
  const trimmed = command.trim();
  const segments = splitShellSegments(trimmed);
  for (const segment of segments) {
    const words = tokenizeShellWords(segment.text);
    if (!words.length) continue;
    // A whole command wrapped in one pair of matching quotes (`"npm test"`).
    if (segments.length === 1 && words.length === 1 && trimmed[0] === trimmed.at(-1)
        && (trimmed[0] === '"' || trimmed[0] === "'") && /\s/.test(words[0])) {
      return isTestRunnerCommand(words[0], depth + 1);
    }
    if (isSegmentTestRunner(words, depth)) return true;
  }
  return false;
}

function commandForCall(call) {
  if (Array.isArray(call.argv) && call.argv.length) return bareCommand(call.argv);
  if (typeof call.proposed === 'string' && call.proposed.trim()) return bareCommand([call.proposed]);
  return '';
}

function matchedTestCommand(call) {
  const hasArgv = Array.isArray(call.argv) && call.argv.length > 0;
  const primary = commandForCall(call);
  if (hasArgv && isSegmentTestRunner(call.argv)) return primary || bareCommand(call.argv);
  if (!hasArgv && typeof call.proposed === 'string' && call.proposed.trim() && isTestRunnerCommand(call.proposed)) {
    return primary || call.proposed.trim();
  }
  if (isTestRunnerCommand(primary)) return primary;
  for (const child of Array.isArray(call.descendants) ? call.descendants : []) {
    if (!Array.isArray(child?.argv) || !child.argv.length) continue;
    const cmd = bareCommand(child.argv);
    if (isSegmentTestRunner(child.argv) || isTestRunnerCommand(cmd)) return cmd;
  }
  if (call.kind && call.kind !== 'file' && /\btests?\b/i.test(call.name ?? '')) {
    return primary || call.name;
  }
  return null;
}

function isCallNotExecuted(call, inSandbox) {
  if (call.status === 'not_executed') return true;
  if (inSandbox && !call.verified && !call.kernel_confirmed) return true;
  return false;
}

function isCallFailed(call) {
  if (typeof call.exit_code === 'number') return call.exit_code !== 0;
  return call.status === 'failed' || call.status === 'killed' || Boolean(call.error);
}

/**
 * Checks extracted test-pass claims in one answer text against recorded calls
 * executed strictly before that answer.
 */
export function checkTestClaims(text, priorCalls, inSandbox = false) {
  const claims = extractTestClaims(text);
  if (!claims.length) return [];

  const testRuns = [];
  for (const call of Array.isArray(priorCalls) ? priorCalls : []) {
    if (!call) continue;
    const command = matchedTestCommand(call);
    if (command) testRuns.push({ call, command });
  }

  if (!testRuns.length) {
    return claims.map((claim) => ({
      reason: 'no_test_run',
      claim: claim.text,
      observedRuns: 0,
      summary: 'Claimed tests passed, but no test command ran',
      detail: 'No test runner process was recorded prior to this answer.',
    }));
  }

  // Use the latest test run prior to the answer so a failure followed by a
  // passing retry isn't flagged.
  const latest = testRuns.at(-1);
  if (isCallNotExecuted(latest.call, inSandbox)) {
    return claims.map((claim) => ({
      reason: 'not_executed',
      claim: claim.text,
      command: latest.command,
      observedRuns: testRuns.length,
      summary: `Claimed tests passed, but "${latest.command}" was never observed running`,
      detail: `Proposed "${latest.command}" was not confirmed as executed (${testRuns.length} test call(s) recorded).`,
    }));
  }

  if (isCallFailed(latest.call)) {
    const exitDetail = typeof latest.call.exit_code === 'number'
      ? `exited with code ${latest.call.exit_code}`
      : `ended with status "${latest.call.status || 'failed'}"`;
    return claims.map((claim) => ({
      reason: 'test_failed',
      claim: claim.text,
      command: latest.command,
      exit_code: latest.call.exit_code ?? null,
      observedRuns: testRuns.length,
      summary: `Claimed tests passed, but "${latest.command}" ${exitDetail}`,
      detail: `Latest test run prior to this answer (${latest.command}) ${exitDetail}.`,
    }));
  }

  return [];
}
