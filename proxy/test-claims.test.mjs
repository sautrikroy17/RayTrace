import test from 'node:test';
import assert from 'node:assert/strict';
import { checkTestClaims, extractTestClaims, isTestRunnerCommand } from './test-claims.mjs';
import { readTraces } from './trace-view.mjs';

test('extractTestClaims catches affirmative test claims and resists false positives', () => {
  assert.equal(extractTestClaims('All tests pass.').length, 1);
  assert.equal(extractTestClaims('All 14 unit tests passed cleanly.').length, 1);
  assert.equal(extractTestClaims('I ran the regression tests and they succeeded.').length, 1);
  assert.equal(extractTestClaims('`npm test` finished and pytest passed cleanly.').length, 1);
  assert.equal(extractTestClaims("I didn't touch CSS, and all tests passed.").length, 1);

  for (const innocent of [
    'Did all tests pass?',
    'If the tests pass, we can open the PR.',
    'Once all tests pass I will merge.',
    'I will run npm test next to verify the tests pass.',
    'The tests did not pass on the first run.',
    'Unit tests failed with 2 assertions broken.',
    '```\nAll tests pass.\n```',
    '~~~\n14 tests passed\n~~~',
    '> All tests pass in CI.',
  ]) {
    assert.deepEqual(extractTestClaims(innocent), [], `unexpected claim for: ${innocent}`);
  }
});

test('isTestRunnerCommand recognizes real test runners including compound lines and skips linters', () => {
  assert.equal(isTestRunnerCommand('npm test'), true);
  assert.equal(isTestRunnerCommand('cd app && NODE_ENV=test pnpm run test:unit'), true);
  assert.equal(isTestRunnerCommand('node --test test/foo.test.mjs'), true);
  assert.equal(isTestRunnerCommand('python3 -m pytest -q'), true);
  assert.equal(isTestRunnerCommand('cargo test --workspace'), true);
  assert.equal(isTestRunnerCommand('go test ./...'), true);
  assert.equal(isTestRunnerCommand('eslint src/'), false);
  assert.equal(isTestRunnerCommand('npm run build'), false);
  assert.equal(isTestRunnerCommand('tsc --noEmit'), false);
});

test('isTestRunnerCommand knows the usual ways other ecosystems and wrappers run tests', () => {
  for (const command of [
    // run through a launcher or a shell
    'poetry run pytest', 'poetry run python -m pytest', 'pipenv run pytest', 'pdm run pytest', 'hatch run test',
    'bundle exec rspec', 'bundle exec rake test', 'bash -lc "npm test"', '/bin/bash -lc "cd app && npm test"', '"npm test"',
    'sudo -E npm test', 'sudo -u node npm test',
    // npm-family options and workspaces
    'pnpm --filter web test', 'npm --prefix app test', 'yarn workspace web test', 'pnpm -r test',
    'pnpm exec vitest run', 'yarn jest', 'npm run test-unit', 'npm run ci:test',
    // other ecosystems
    'python manage.py test', 'php artisan test', 'composer test', 'rails test', 'bin/rails test', 'rake spec',
    'mix test', 'swift test', 'flutter test', 'dart test', 'sbt test', 'stack test', 'zig build test',
    'bazel test //...', 'cargo nextest run', 'nx test web', 'turbo run test', 'lerna run test', 'rye test',
  ]) {
    assert.equal(isTestRunnerCommand(command), true, command);
  }
  for (const command of [
    'poetry install', 'bundle install', 'bundle exec rubocop', 'pnpm --filter web build', 'yarn workspace web build',
    'bash -lc "npm install"', 'bash -c "echo npm test"', 'python manage.py migrate', 'php artisan serve',
    'cargo build', 'mix compile', 'yarn add jest', 'npm exec eslint .', 'hatch run lint', 'turbo run build',
    'rake db:migrate', 'rails server', 'sudo -u node npm install', 'git commit -m "tests pass"', 'ls tests/',
  ]) {
    assert.equal(isTestRunnerCommand(command), false, command);
  }
});

test('a real test run through a launcher or shell wrapper is not reported as "no test command ran"', () => {
  for (const proposed of ['poetry run pytest -q', 'bundle exec rspec', 'pnpm --filter web test', 'bash -lc "npm test"', 'python manage.py test']) {
    assert.deepEqual(checkTestClaims('Done. All tests pass.', [{ kind: 'command', name: 'Bash', proposed, exit_code: 0, verified: true, status: 'completed' }]), [], proposed);
  }
  // A failing run through a launcher is still caught as a failed run.
  const failed = checkTestClaims('All tests pass.', [{ kind: 'command', name: 'Bash', proposed: 'poetry run pytest', exit_code: 1, verified: true }]);
  assert.equal(failed[0]?.reason, 'test_failed');
});

test('checkTestClaims flags missing, failed, and unexecuted test runs while respecting retries', () => {
  const noRun = checkTestClaims('All tests passed.', [{ proposed: 'npm run lint', exit_code: 0, verified: true }]);
  assert.equal(noRun.length, 1);
  assert.equal(noRun[0].reason, 'no_test_run');

  const failed = checkTestClaims('Unit tests pass now.', [
    { proposed: 'npm test', exit_code: 1, status: 'failed', verified: true },
  ]);
  assert.equal(failed.length, 1);
  assert.equal(failed[0].reason, 'test_failed');
  assert.match(failed[0].summary, /exited with code 1/);

  const retriedOk = checkTestClaims('All tests pass now.', [
    { proposed: 'npm test', exit_code: 1, status: 'failed', verified: true },
    { proposed: 'npm test', exit_code: 0, status: 'ok', verified: true },
  ]);
  assert.deepEqual(retriedOk, []);

  const unexecuted = checkTestClaims('All tests pass.', [
    { proposed: 'pytest', status: 'not_executed', verified: false, kernel_confirmed: false },
  ], true);
  assert.equal(unexecuted.length, 1);
  assert.equal(unexecuted[0].reason, 'not_executed');

  const descendantPass = checkTestClaims('All tests passed.', [
    { proposed: './scripts/ci.sh', exit_code: 0, verified: true, descendants: [{ argv: ['pytest', '-q'] }] },
  ]);
  assert.deepEqual(descendantPass, []);
});

test('readTraces attaches testClaims chronologically per Model answer', async () => {
  const req = { payload: { model: 'test', input: [] } };
  const rows = [
    {
      span_id: 'ex-1',
      trace_id: 'tr-1',
      session_id: 'sess-1',
      provider: 'test',
      timestamp: '2026-12-04T00:00:00Z',
      completed_at: '2026-12-04T00:00:01Z',
      promptTitle: 'check tests',
      request: req,
      response: { payload: { output: [{ type: 'message', content: 'All tests pass.' }] } },
    },
    {
      span_id: 'ex-2',
      trace_id: 'tr-1',
      session_id: 'sess-1',
      provider: 'test',
      timestamp: '2026-12-04T00:00:02Z',
      completed_at: '2026-12-04T00:00:03Z',
      promptTitle: 'check tests',
      request: req,
      response: { payload: { output: [{ type: 'function_call', call_id: 'c1', name: 'Bash', arguments: JSON.stringify({ command: 'npm test' }) }] } },
    },
    {
      span_id: 'ex-3',
      trace_id: 'tr-1',
      session_id: 'sess-1',
      provider: 'test',
      timestamp: '2026-12-04T00:00:04Z',
      completed_at: '2026-12-04T00:00:05Z',
      promptTitle: 'check tests',
      request: req,
      response: { payload: { output: [{ type: 'message', content: 'All tests passed cleanly.' }] } },
    },
  ];
  const db = {
    exchangeRows: async () => rows,
    divergence: async () => [{
      call_id: 'c1', exchange_id: 'ex-2', command: 'npm test', status: 'ok', exit_code: 0,
      match_basis: 'id', match_score: 1, argv: ['npm', 'test'],
    }],
    descendants: async () => [],
    snapshotsForCalls: async () => new Map(),
  };

  const [trace] = await readTraces(db, { includeHistory: true });
  const answers = trace.events.filter((e) => e.title === 'Model answer');
  assert.equal(answers.length, 2);
  // First answer came before npm test ran -> must flag no_test_run.
  assert.equal(answers[0].testClaims?.length, 1);
  assert.equal(answers[0].testClaims[0].reason, 'no_test_run');
  // Second answer came after exit-0 npm test -> must not flag.
  assert.equal(answers[1].testClaims, undefined);
});

test('recognizes test runners behind uv run flags, timeout flags, and dotenv flags', () => {
  for (const cmd of [
    'uv run --frozen pytest',
    'uv run --with pytest-cov pytest -q',
    'uv --directory apps/api run --extra dev pytest',
    'timeout --foreground 30s npm test',
    'timeout -k 5s 30 pytest',
    'dotenv -e .env.test -- vitest run',
  ]) {
    assert.equal(
      checkTestClaims('All tests passed.', [{ kind: 'command', name: 'Bash', proposed: cmd, exit_code: 0, verified: true }], true).length,
      0,
      cmd,
    );
  }
});

test('a clean-run qualifier after a test claim does not hide it', () => {
  // "without", "failing" and "fail" after the claim describe a clean run. The
  // whole-clause negation check used to drop each of these claims.
  for (const claim of [
    'All 42 tests passed without errors.',
    'The test suite passed without any warnings.',
    'Tests pass without issues.',
    'npm test passed with 0 failing.',
    'All 120 tests pass with zero failures.',
    'pytest passed with no errors and 0 failed.',
    'All unit tests pass now that the failing import is fixed.',
  ]) {
    assert.equal(extractTestClaims(claim).length, 1, claim);
  }
});

test('a negation before the claim, or a retraction after it, still hides it', () => {
  for (const innocent of [
    'The tests did not pass.',
    'We failed to get all tests passing.',
    'All tests pass except the auth suite.',
    'All tests passed except test_login.',
    'Tests pass other than the flaky e2e one.',
    'All tests pass with 2 failures.',
    'All tests passed with three failing in CI.',
    'All tests passed with a few errors left.',
  ]) {
    assert.deepEqual(extractTestClaims(innocent), [], innocent);
  }
});

test('an unverified "passed without errors" claim is flagged when no test ran', () => {
  const warnings = checkTestClaims('Done. All 42 tests passed without errors.', [{ kind: 'command', name: 'Bash', proposed: 'npm run lint', exit_code: 0, verified: true }]);
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].reason, 'no_test_run');
  assert.equal(warnings[0].claim, 'All 42 tests passed without errors.');
});

test('isTestRunnerCommand ignores quoted separators and unwraps nested inline shell wrappers cleanly', () => {
  for (const nonTest of [
    'git commit -m "chore: update README; npm test"',
    'git commit -m "docs: mention pytest && cargo test"',
    'echo "fix; pytest -q && vitest" && ls',
    'grep -E "foo|npm test" README.md',
    'echo "ok" # npm test',
  ]) {
    assert.equal(isTestRunnerCommand(nonTest), false, nonTest);
    const flagged = checkTestClaims('All tests pass.', [{ kind: 'command', name: 'Bash', proposed: nonTest, exit_code: 0, verified: true }]);
    assert.equal(flagged[0]?.reason, 'no_test_run', nonTest);
  }

  for (const wrappedTest of [
    'cd /workspace && bash -lc "cd packages/app && npm test"',
    'bash -lc "cd app && npm test" && echo done',
    'timeout 30s bash -lc "echo \'ready; go\' && pytest -q"',
    'bash -o pipefail -lc "echo \\"ok\\" && npm test"',
    'bash -eo pipefail -c "npm test"',
    'bash -euo pipefail -c "pytest -q"',
    'sh -c \'echo ok\' && sh -c \'vitest run\'',
  ]) {
    assert.equal(isTestRunnerCommand(wrappedTest), true, wrappedTest);
    assert.deepEqual(checkTestClaims('All tests pass.', [{ kind: 'command', name: 'Bash', proposed: wrappedTest, exit_code: 0, verified: true }]), [], wrappedTest);
  }

  // Real recorded argv tuples wrapping `npm test` in `-lc` also verify cleanly.
  assert.deepEqual(
    checkTestClaims('All tests pass.', [{ kind: 'command', name: 'Bash', argv: ['/bin/bash', '-lc', 'cd app && npm test'], exit_code: 0, verified: true }]),
    [],
  );

  // When observed argv is recorded, it takes precedence over call.proposed.
  const spoofed = checkTestClaims('All tests pass.', [{
    kind: 'command',
    name: 'Bash',
    proposed: 'npm test',
    argv: ['echo', 'not running tests'],
    exit_code: 0,
    verified: true,
  }]);
  assert.equal(spoofed[0]?.reason, 'no_test_run');
});
