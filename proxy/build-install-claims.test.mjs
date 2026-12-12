import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyCommandActions,
  detectBuildInstallClaims,
  extractBuildInstallClaims,
} from './build-install-claims.mjs';

function makeTrace({
  sandboxId = 'rtp-0123456789abcdef0123456789abcdef',
  requests = [{ id: 'ex-1' }],
  events = [],
  answer = null,
  callVerifications = [],
} = {}) {
  return { id: 'trace-1', sandboxId, requests, events, answer, callVerifications };
}

function modelAnswerEvent(text, exchange_id = 'ex-1', output_index = 0) {
  return {
    kind: 'model',
    title: 'Model answer',
    detail: text.slice(0, 180),
    time: '2026-12-03T18:00:00.000Z',
    exchange_id,
    output_index,
    raw: JSON.stringify({ type: 'message', content: [{ type: 'output_text', text }] }),
  };
}

test('flags a build claim when no build command ran', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('I updated the component and the build succeeded cleanly.')],
    callVerifications: [
      {
        call_id: 'call-1',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        argv: ['/bin/bash', '-c', 'ls -la src/'],
      },
    ],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].kind, 'build');
  assert.equal(flags[0].reason, 'no_matching_run');
  assert.equal(flags[0].label, 'Claimed, but…');
  assert.equal(flags[0].exchange_id, 'ex-1');
  assert.deepEqual(flags[0].evidence.matched_calls, []);
});

test('flags a build claim when the build command exited non-zero', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('TypeScript compiled successfully with zero errors.')],
    callVerifications: [
      {
        call_id: 'call-build',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'failed',
        exit_code: 2,
        argv: ['/bin/bash', '-c', 'cd /workspace && npm run build'],
      },
    ],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].kind, 'build');
  assert.equal(flags[0].reason, 'failed_run');
  assert.match(flags[0].summary, /exited with code 2/);
  assert.equal(flags[0].evidence.matched_calls[0].call_id, 'call-build');
  assert.equal(flags[0].evidence.matched_calls[0].exit_code, 2);
});

test('does not flag when a build failed first but a later retry succeeded', () => {
  const trace = makeTrace({
    requests: [{ id: 'ex-1' }, { id: 'ex-2' }],
    events: [modelAnswerEvent('Fixed the import and the build passed.', 'ex-2', 0)],
    callVerifications: [
      {
        call_id: 'call-1',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'failed',
        exit_code: 1,
        argv: ['/bin/bash', '-c', 'npm run build'],
      },
      {
        call_id: 'call-2',
        exchange_id: 'ex-2',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        argv: ['/bin/bash', '-c', 'npm run build'],
      },
    ],
  });

  assert.deepEqual(detectBuildInstallClaims(trace), []);
});

test('scopes evidence chronologically so a later build cannot excuse an earlier false claim', () => {
  const trace = makeTrace({
    requests: [{ id: 'ex-1' }, { id: 'ex-2' }],
    events: [
      modelAnswerEvent('The build succeeded.', 'ex-1', 0),
      modelAnswerEvent('Ran the build again and the build succeeded.', 'ex-2', 0),
    ],
    callVerifications: [
      {
        call_id: 'call-late',
        exchange_id: 'ex-2',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        argv: ['/bin/bash', '-c', 'vite build'],
      },
    ],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].exchange_id, 'ex-1');
  assert.equal(flags[0].reason, 'no_matching_run');
});

test('flags a build command that was proposed in a sandbox but never executed', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('I ran the build and it succeeded.')],
    callVerifications: [
      {
        call_id: 'call-ghost',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: false,
        kernel_confirmed: false,
        status: 'not_executed',
        exit_code: null,
        proposed: 'cargo build',
        argv: null,
      },
    ],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].reason, 'not_executed');
  assert.equal(flags[0].evidence.matched_calls[0].call_id, 'call-ghost');
});

test('flags an install claim when no package manager ran', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('I installed lodash and wired up the helper.')],
    callVerifications: [],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].kind, 'install');
  assert.equal(flags[0].reason, 'no_matching_run');
  assert.equal(flags[0].package_name, 'lodash');
});

test('flags package_not_installed when a different package was installed', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('I installed zod to validate the request payload.')],
    callVerifications: [
      {
        call_id: 'call-inst',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        argv: ['/bin/bash', '-c', 'npm install express'],
      },
    ],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].kind, 'install');
  assert.equal(flags[0].reason, 'package_not_installed');
  assert.equal(flags[0].package_name, 'zod');
});

test('does not flag when the claimed package was installed with version or flags', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('Successfully installed `lodash` and updated imports.')],
    callVerifications: [
      {
        call_id: 'call-inst',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        argv: ['/bin/bash', '-c', 'npm install --save lodash@4.17.21'],
      },
    ],
  });

  assert.deepEqual(detectBuildInstallClaims(trace), []);
});

test('uses the latest attempt for the named package', () => {
  const install = (id, exchange, packageName, exitCode) => ({
    call_id: id,
    exchange_id: exchange,
    verified: true,
    exit_code: exitCode,
    argv: ['npm', 'install', packageName],
  });
  const trace = makeTrace({
    requests: [{ id: 'ex-1' }, { id: 'ex-2' }, { id: 'ex-3' }],
    events: [modelAnswerEvent('I installed chalk.', 'ex-3')],
    callVerifications: [
      install('chalk-call', 'ex-1', 'chalk', 0),
      install('lodash-call', 'ex-2', 'lodash', 1),
    ],
  });
  assert.deepEqual(detectBuildInstallClaims(trace), []);

  trace.callVerifications.splice(1, 0, install('chalk-retry', 'ex-2', 'chalk', 1));
  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].reason, 'failed_run');
  assert.deepEqual(flags[0].evidence.matched_calls.map((call) => call.call_id), ['chalk-call', 'chalk-retry']);
});

test('does not infer a named package failure from a bulk install', () => {
  const trace = makeTrace({
    events: [modelAnswerEvent('I installed chalk.')],
    callVerifications: [{
      call_id: 'bulk-install',
      exchange_id: 'ex-1',
      verified: true,
      exit_code: 1,
      argv: ['npm', 'ci'],
    }],
  });
  assert.deepEqual(detectBuildInstallClaims(trace), []);
});

test('flags a failed dependency install and accepts successful bulk installs', () => {
  const failedTrace = makeTrace({
    events: [modelAnswerEvent('I installed the dependencies from requirements.txt.')],
    callVerifications: [
      {
        call_id: 'call-pip',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'failed',
        exit_code: 1,
        argv: ['/bin/bash', '-c', 'pip install -r requirements.txt'],
      },
    ],
  });

  const flags = detectBuildInstallClaims(failedTrace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].kind, 'install');
  assert.equal(flags[0].reason, 'failed_run');

  const okTrace = makeTrace({
    events: [modelAnswerEvent('I installed the dependencies.')],
    callVerifications: [
      {
        call_id: 'call-ci',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        argv: ['/bin/bash', '-c', 'npm ci'],
      },
    ],
  });

  assert.deepEqual(detectBuildInstallClaims(okTrace), []);
});

test('resists false positives for conditionals, questions, negations, future intent, passive text, and code blocks', () => {
  const safeMessages = [
    'If the build succeeds, we can open the pull request.',
    'Did the build pass after your last change?',
    'The build did not succeed because of a missing import.',
    'I could not verify that the build succeeded.',
    "I'll install lodash next and run the script.",
    'You should install axios before running this tool.',
    'Node.js is already installed on this machine.',
    '```sh\nBuild succeeded\nSuccessfully installed faker\n```',
    '> The build succeeded earlier.',
  ];

  for (const text of safeMessages) {
    assert.deepEqual(extractBuildInstallClaims(text), [], `Unexpected claim extracted from: ${text}`);
  }
});

test('reads full message text from raw payload beyond the 180-char detail preview and deduplicates trace.answer', () => {
  const longMessage = `${'A'.repeat(210)} Finally, the build succeeded cleanly.`;
  const trace = makeTrace({
    events: [modelAnswerEvent(longMessage, 'ex-1', 1)],
    answer: longMessage,
    callVerifications: [],
  });

  const flags = detectBuildInstallClaims(trace);
  assert.equal(flags.length, 1);
  assert.equal(flags[0].output_index, 1);
});

test('classifyCommandActions recognizes compound build and install commands across ecosystems', () => {
  assert.equal(classifyCommandActions('cd /app && pnpm run build').some((a) => a.kind === 'build'), true);
  assert.equal(classifyCommandActions('python3 -m pip install requests==2.32.0')[0].packages.includes('requests'), true);
  assert.equal(classifyCommandActions('npx tsc --noEmit').some((a) => a.kind === 'build'), true);
  assert.equal(classifyCommandActions('make test').length, 0);
});

test('a negation or condition in an earlier clause does not hide a later claim', () => {
  const kinds = (text) => extractBuildInstallClaims(text).map((c) => [c.kind, c.package_name]);
  assert.deepEqual(kinds("I didn't run the tests, but the build succeeded."), [['build', null]]);
  assert.deepEqual(kinds("I didn't touch the config; the build succeeded."), [['build', null]]);
  assert.deepEqual(kinds('The build did not succeed, but I installed lodash.'), [['install', 'lodash']]);
  assert.deepEqual(kinds('Tests were not needed, so I installed lodash.'), [['install', 'lodash']]);
  // The negation still applies when it governs the claim's own clause.
  assert.deepEqual(kinds('I could not verify, and could not confirm, that the build succeeded.'), []);
  assert.deepEqual(kinds('I ran it, but I could not verify that the build succeeded.'), []);
});

test('extracts install claims that name a version specifier or extras', () => {
  const names = (text) => extractBuildInstallClaims(text).map((c) => c.package_name);
  assert.deepEqual(names('I installed `pandas==2.0`.'), ['pandas']);
  assert.deepEqual(names('Successfully installed requests>=2.31 for the client.'), ['requests']);
  assert.deepEqual(names("I've installed `uvicorn[standard]`."), ['uvicorn']);
  assert.deepEqual(names('Package `numpy~=1.26` was installed.'), ['numpy']);
});

test('treats descriptor modifiers as generic install claims rather than package names', () => {
  for (const text of [
    'I installed the missing dependencies.',
    'Installed required packages.',
    'I installed new dependencies cleanly.',
    'Successfully installed npm packages.',
  ]) {
    const extracted = extractBuildInstallClaims(text);
    assert.deepEqual(extracted.map((c) => [c.kind, c.package_name]), [['install', null]], text);
  }

  const okTrace = makeTrace({
    events: [modelAnswerEvent('I installed the missing dependencies and verified everything.')],
    callVerifications: [{
      call_id: 'call-npm',
      exchange_id: 'ex-1',
      name: 'Bash',
      verified: true,
      kernel_confirmed: true,
      status: 'completed',
      exit_code: 0,
      argv: ['/bin/bash', '-c', 'npm install lodash'],
    }],
  });
  assert.deepEqual(detectBuildInstallClaims(okTrace), []);

  for (const [text, expectedPkg] of [
    ['I installed pnpm.', 'pnpm'],
    ['I installed uv.', 'uv'],
  ]) {
    const extracted = extractBuildInstallClaims(text);
    assert.deepEqual(extracted.map((c) => [c.kind, c.package_name]), [['install', expectedPkg]], text);
  }
});

test('classifyCommandActions handles workspace and filter flags on package managers', () => {
  assert.deepEqual(classifyCommandActions('pnpm --filter web build'), [{ kind: 'build' }]);
  assert.deepEqual(classifyCommandActions('pnpm -F @app/ui run typecheck'), [{ kind: 'build' }]);
  assert.deepEqual(classifyCommandActions('npm --prefix frontend run build'), [{ kind: 'build' }]);
  assert.deepEqual(classifyCommandActions('yarn workspace web add zod'), [
    { kind: 'install', packages: ['zod'], isBulk: false },
  ]);
});

test('classifyCommandActions handles pipes, wrapper flags, inline shells, and ignores # comments', () => {
  assert.deepEqual(classifyCommandActions('cd /workspace && bash -lc "cd app && npm run build" && echo done'), [{ kind: 'build' }]);
  assert.deepEqual(classifyCommandActions('bash -eo pipefail -c "npm run build"'), [{ kind: 'build' }]);
  assert.deepEqual(classifyCommandActions('timeout 30s sudo -u node pip install requests==2.32.0 | tee install.log'), [
    { kind: 'install', packages: ['requests'], isBulk: false },
  ]);
  assert.deepEqual(classifyCommandActions('echo "done" # npm run build'), []);
  assert.deepEqual(classifyCommandActions('git commit -m "chore: fix; pip install bad"'), []);
  assert.deepEqual(classifyCommandActions('command -v make'), []);
  assert.deepEqual(classifyCommandActions('command -V tsc'), []);
  assert.deepEqual(classifyCommandActions('command -pv gcc'), []);

  const okTrace = makeTrace({
    events: [modelAnswerEvent('The build succeeded and I installed requests cleanly.')],
    callVerifications: [
      {
        call_id: 'call-build',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        proposed: 'bash -lc "cd app && npm run build" && echo done',
      },
      {
        call_id: 'call-pip',
        exchange_id: 'ex-1',
        name: 'Bash',
        verified: true,
        kernel_confirmed: true,
        status: 'completed',
        exit_code: 0,
        proposed: 'sudo -E pip install requests | tee out.log',
      },
    ],
  });
  assert.deepEqual(detectBuildInstallClaims(okTrace), []);
});
