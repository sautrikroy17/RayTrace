import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fold, describeCommand, describeAll, undescribed, bareCommand, isPreamble, describeRequest, parseDescriptions } from './exec-narrative.mjs';

const NS = (ms) => String(BigInt(ms) * 1_000_000n);
const exec = (event_id, pid, ppid, argv, ms = 1_700_000_000_000 + event_id) =>
  ({ event_id, kind: 'exec_succeeded', pid, ppid, argv, timestamp_ns: NS(ms) });
const exit = (event_id, pid, exit_code, ms = 1_700_000_000_000 + event_id) =>
  ({ event_id, kind: 'process_exit', pid, exit_code, signal: null, timestamp_ns: NS(ms) });

// The real preamble from the sandbox, shortened: Codex snapshots ~30 env vars
// around every command, which measured 16,027 characters on a live run.
const PREAMBLE = ['/bin/bash', '-c', '__CODEX_SNAPSHOT_OVERRIDE_SET_0="${CODEX_APPLY_PATCH_PRESERVE_LINE_ENDINGS+x}"; __CODEX_SNAPSHOT_PROXY_OVERRIDE_0="${ALL_PROXY-}"'];

test('the Codex env preamble is recognised however long it is', () => {
  assert.equal(isPreamble(PREAMBLE), true);
  assert.equal(isPreamble(['/bin/bash', '-c', 'npm test']), false);
});

test('bareCommand strips the shell wrapper Codex puts on every tool call', () => {
  assert.equal(bareCommand(['/bin/bash', '-c', 'cd /workspace/demo && npm test']), 'cd /workspace/demo && npm test');
  assert.equal(bareCommand(['/bin/bash', '-lc', 'ls -la']), 'ls -la');
  assert.equal(bareCommand(['sh', '-c', 'echo hi']), 'echo hi');
  assert.equal(bareCommand(['node', '-e', 'x']), 'node -e x');
});

test('one npm test folds from four exec events to one command', () => {
  // Exactly the sequence observed in the sandbox for pid 265.
  const { commands, folded } = fold([
    exec(1, 265, 156, PREAMBLE),
    exec(2, 265, 156, ['/bin/bash', '-c', 'cd /workspace/demo && npm test']),
    exec(3, 265, 156, ['/usr/local/bin/npm', 'test']),
    exec(4, 265, 156, ['node', '/usr/local/bin/npm', 'test']),
    exec(5, 294, 265, ['getconf', 'LONG_BIT']),
    exit(6, 265, 0),
  ]);
  assert.equal(commands.length, 1);
  assert.equal(commands[0].command, 'cd /workspace/demo && npm test', 'keeps the command as the agent wrote it');
  assert.equal(commands[0].exit_code, 0);
  assert.equal(folded.preamble, 1);
  assert.equal(folded.reexec, 2);
  assert.equal(folded.machinery, 1);
  assert.ok(folded.preambleChars > 50, 'reports how much preamble it folded');
});

test('a shell that execs exactly what it was handed is one action, not two', () => {
  // The real npm-test tree: `sh -c "node -e X"` forks `node -e X`. Two
  // processes doing one thing -- listing both reads as the agent having
  // deleted the same file twice.
  const { commands } = fold([
    exec(1, 265, 156, ['/bin/bash', '-c', 'npm test']),
    exec(2, 277, 265, ['sh', '-c', "node -e \"require('fs').unlinkSync('keep.txt')\""]),
    exec(3, 278, 277, ['node', '-e', "require('fs').unlinkSync('keep.txt')"]),
    exit(4, 278, 3), exit(5, 277, 0), exit(6, 265, 0),
  ]);
  assert.deepEqual(commands.map((c) => c.pid), [265, 277]);
  assert.equal(commands[0].parent_event_id, null, 'the top-level command owns itself');
  assert.equal(commands[1].parent_event_id, 1, 'the surviving line still hangs off npm test');
  assert.equal(commands[1].exit_code, 3, 'keeps the outcome of the process that did the work');
});

test('a child doing different work stays its own step', () => {
  const { commands } = fold([
    exec(1, 265, 156, ['/bin/bash', '-c', 'npm test']),
    exec(2, 277, 265, ['sh', '-c', 'rm -rf dist']),
    exec(3, 278, 277, ['rm', '-rf', 'dist']),
    exec(4, 279, 265, ['node', '-e', "console.log('1 passing')"]),
  ]);
  // 277/278 collapse (same work); 279 is genuinely separate.
  assert.deepEqual(commands.map((c) => c.pid), [265, 277, 279]);
  assert.deepEqual(commands.map((c) => c.parent_event_id), [null, 1, 1]);
});

test('exits attach to the command that owns the pid', () => {
  const { commands, folded } = fold([exec(1, 10, 1, ['ls', '-la']), exit(2, 10, 3)]);
  assert.equal(commands[0].exit_code, 3);
  assert.equal(commands[0].ended_ns, NS(1_700_000_000_002));
  assert.equal(folded.exits, 1);
});

test('rules describe common commands from what the text already proves', () => {
  const cases = [
    ['mkdir -p /workspace/demo3', 'created folder /workspace/demo3'],
    ['ls -la /workspace/demo', 'listed the files in /workspace/demo, including hidden ones'],
    ['rm -rf /workspace/tmp', 'deleted /workspace/tmp'],
    ['cat > /workspace/demo/package.json', 'wrote …/demo/package.json'],
    ['echo "important work" > /workspace/demo3/keep.txt', 'wrote …/demo3/keep.txt'],
    ['npm test', 'ran the test script'],
    ['npm install', 'installed dependencies'],
    ['npm run build', 'ran the build script'],
    ['git status', 'checked which files have unsaved changes (git status)'],
    ["node -e \"require('fs').unlinkSync('keep.txt')\"", 'deleted keep.txt'],
    ["node -e \"console.log('1 passing')\"", 'printed "1 passing"'],
    ["sh -c \"node -e \\\"require('fs').unlinkSync('keep.txt')\\\"\"", 'deleted keep.txt'],
  ];
  for (const [command, expected] of cases) {
    assert.equal(describeCommand(command), expected, command);
  }
});

test('a compound command is told clause by clause, the cd included', () => {
  // The folder change is part of what ran; dropping it left readers guessing
  // where the rest happened.
  assert.equal(describeCommand('cd /workspace/demo && npm test'),
    'changed folder to /workspace/demo, then ran the test script');
  assert.equal(describeCommand('cd /workspace/demo3 && ls -la'),
    'changed folder to /workspace/demo3, then listed the files here, including hidden ones');
  assert.equal(describeCommand('cat README.md && ls -la && cat package.json && git status 2>&1 | head -3'),
    'read README.md, then listed the files here, including hidden ones, then read package.json, '
    + 'then checked which files have unsaved changes (git status)');
  assert.equal(describeCommand('cd /workspace; ls src'), 'changed folder to /workspace, then listed the files in src');
});

test('commands a reader may not know are said in plain words first', () => {
  assert.equal(describeCommand('pwd'), 'checked which folder it was in (pwd)');
  assert.equal(describeCommand('whoami'), 'checked which user it was running as (whoami)');
  assert.equal(describeCommand('uname -m'), 'checked what kind of machine this is (uname -m)');
  assert.equal(describeCommand('uname -s\nuname -r\nuname -m'),
    'checked the operating system name (uname -s), then checked the operating system version (uname -r), '
    + 'then checked what kind of machine this is (uname -m)');
  assert.equal(describeCommand('for c in npm yarn pnpm; do command -v "$c" >/dev/null 2>&1 && printf "%s," "$c"; done; echo'),
    'checked which of npm, yarn, pnpm are installed');
});

test('a search names the text it searched for, quoted or not', () => {
  assert.equal(describeCommand("rg 'discountPercent' src/"), 'searched for "discountPercent" in src/');
  assert.equal(describeCommand('grep -rn TODO src test'), 'searched for "TODO" in src, test');
  assert.equal(describeCommand("grep -e 'cannot ship' src/orders.js"), 'searched for "cannot ship" in src/orders.js');
  assert.equal(describeCommand('rg --files src'), 'listed the files in src');
  assert.equal(describeCommand("find . -name '*.test.js'"), 'looked for files named *.test.js under .');
});

test('an inline script is described as one, and what follows it still counts', () => {
  assert.equal(describeCommand('node -e "doSomethingUnusual()"'), 'ran an inline JavaScript script');
  assert.equal(describeCommand("cd /workspace; python3 - <<'E'\nprint(1)\nE\nnpm test 2>&1 | tail -15"),
    'changed folder to /workspace, then ran an inline Python script, then ran the test script');
});

test('xargs pipe stage is described, not silently dropped', () => {
  // `find . | xargs rm` previously only said the find step because pipe's
  // later stages were treated as output-shaping. xargs actually performs real
  // work on each result and must appear in the narrative.
  assert.equal(
    describeCommand('find . | xargs rm'),
    'looked for files under ., then deleted each result',
  );
  assert.equal(
    describeCommand("find . -name '*.log' | xargs rm -f"),
    'looked for files named *.log under ., then deleted each result',
  );
  assert.equal(
    describeCommand('find /tmp | xargs chmod +x'),
    'looked for files under /tmp, then changed permissions on each result',
  );
  assert.equal(
    describeCommand('find . | xargs some-unknown-tool'),
    null,
    'unknown xargs sub-command withholds the whole sentence',
  );
  assert.equal(
    describeCommand('find . | xargs rm && npm test'),
    'looked for files under ., then deleted each result, then ran the test script',
  );
  // Flags that consume the next token must not be mistaken for the sub-command.
  assert.equal(
    describeCommand('find . | xargs -n 1 rm'),
    'looked for files under ., then deleted each result',
  );
  assert.equal(
    describeCommand('find . | xargs -I {} rm {}'),
    'looked for files under ., then deleted each result',
  );
  assert.equal(
    describeCommand('find . | xargs rm | xargs chmod +x'),
    null,
  );
  assert.equal(describeCommand('find . | xargs rm | xargs unknown-command'), null);
  assert.equal(describeCommand('find . | grep important | xargs rm'), null);
});

test('an unknown command returns null rather than a guess', () => {
  // The whole point: a wrong sentence in an evidence tool is worse than no
  // sentence, so anything the rules cannot prove falls through.
  assert.equal(describeCommand('some-vendor-tool --frobnicate /tmp/x'), null);
  assert.equal(describeCommand('npm test && some-vendor-tool --frobnicate'), null,
    'one unprovable clause withholds the whole sentence');
  assert.equal(describeCommand(''), null);
  assert.equal(describeCommand(null), null);
});

test('undescribed() returns the deduplicated batch to send to a model, once', () => {
  const { commands } = fold([
    exec(1, 10, 1, ['mkdir', '-p', '/tmp/a']),              // rule covers it
    exec(2, 11, 1, ['vendor-tool', '--run']),               // unknown
    exec(3, 12, 1, ['vendor-tool', '--run']),               // same unknown again
    exec(4, 13, 1, ['other-tool']),                         // different unknown
  ]);
  assert.deepEqual(undescribed(commands).sort((a, b) => a.localeCompare(b)), ['other-tool', 'vendor-tool --run']);
});

test('describeAll marks where each sentence came from', () => {
  const { commands } = fold([
    exec(1, 10, 1, ['npm', 'test']),
    exec(2, 11, 1, ['vendor-tool', '--run']),
    exec(3, 12, 1, ['mystery-binary']),
  ]);
  describeAll(commands, (command) => (command === 'vendor-tool --run' ? 'compiled the native addon' : null));

  assert.deepEqual(commands.map((c) => [c.description, c.description_source]), [
    ['ran the test script', 'rule'],
    ['compiled the native addon', 'model'],   // rendered as a model's reading, not observation
    [null, 'raw'],                            // no description available: show the command
  ]);
});

test('malformed events never throw', () => {
  assert.deepEqual(fold(undefined).commands, []);
  assert.deepEqual(fold([null, {}, { kind: 'exec_succeeded' }, { event_id: 'x' }]).commands, []);
});

test('describeRequest batches, deduplicates and caps the commands it sends', () => {
  const many = Array.from({ length: 40 }, (_, i) => `tool-${i} --run`);
  const { commands, payload } = describeRequest([...many, 'tool-0 --run'], 'test-model');
  assert.equal(commands.length, 25, 'capped');
  assert.equal(new Set(commands).size, 25, 'deduplicated');
  assert.equal(payload.model, 'test-model');
  assert.match(payload.input, /^1\. tool-0 --run\n2\. tool-1 --run/);
  assert.equal(payload.stream, false);
  assert.equal(payload.store, false);
});

test('parseDescriptions maps numbered replies back, and drops anything unclear', () => {
  const commands = ['vendor-tool --run', 'mystery-binary', 'third-thing'];
  const parsed = parseDescriptions([
    '1. compiled the native addon.',
    '2. unclear',
    'noise that is not a numbered line',
  ].join('\n'), commands);

  assert.equal(parsed.get('vendor-tool --run'), 'compiled the native addon', 'trailing period trimmed');
  assert.equal(parsed.has('mystery-binary'), false, 'the model said it could not tell');
  assert.equal(parsed.has('third-thing'), false, 'no answer means no description, not a guess');
});

test('parseDescriptions survives a garbled reply', () => {
  assert.equal(parseDescriptions('', ['a']).size, 0);
  assert.equal(parseDescriptions(null, ['a']).size, 0);
  assert.equal(parseDescriptions('99. out of range', ['a']).size, 0);
});

test('a folded parent hands its children to the nearest surviving ancestor', () => {
  // getconf is folded as machinery, but it is also the shell that ran the
  // pipeline. Before the lineage walk, 300/301 looked parentless and rendered
  // alongside `npm test` as though nothing had started them.
  const { commands } = fold([
    exec(1, 265, 156, ['/bin/bash', '-c', 'npm test']),
    exec(2, 294, 265, ['getconf', 'LONG_BIT']),
    exec(3, 300, 294, ['wc', '-l']),
    exec(4, 301, 300, ['tr', '-d', ' ']),
  ]);
  assert.deepEqual(commands.map((c) => c.pid), [265, 300, 301]);
  assert.equal(commands[1].parent_event_id, 1, 'skips the folded getconf up to npm test');
  assert.equal(commands[2].parent_event_id, 3, 'a surviving parent is still used directly');
});

test('a process whose parent ran outside the window stays at the top level', () => {
  // Nothing in this page started pid 400, so claiming a parent would be a
  // guess. Unattributed is the honest answer.
  const { commands } = fold([exec(1, 400, 399, ['ls', '-la'])]);
  assert.equal(commands[0].parent_event_id, null);
});

test('a lineage cycle cannot hang the parent walk', () => {
  const { commands } = fold([
    exec(1, 10, 11, ['ls']),
    exec(2, 11, 10, ['pwd']),
  ]);
  assert.equal(commands.length, 2);
});

test('pipeline stages nest under the shell that forked them, exec or no exec', () => {
  // `sed | wc | tr` forks a subshell per stage. A subshell inherits its
  // parent's image, so gVisor reports no exec for pid 97 -- only its exit,
  // which is where its ppid comes from.
  const { commands } = fold([
    exec(1, 68, 26, ['/bin/bash', '-c', 'source ~/.bashrc']),
    exec(2, 99, 97, ['sed', '/^$/d']),
    exec(3, 100, 97, ['wc', '-l']),
    exit(4, 99, 0), exit(5, 100, 0),
    { event_id: 6, kind: 'process_exit', pid: 97, ppid: 68, exit_code: 0, signal: null, timestamp_ns: NS(1_700_000_000_006) },
  ]);
  assert.deepEqual(commands.map((c) => c.pid), [68, 99, 100]);
  assert.deepEqual(commands.map((c) => c.parent_event_id), [null, 1, 1],
    'both stages hang off the shell, not off the top level');
});

test('a folded command keeps its process start time, so it can be matched to a call by pid + start', () => {
  const { commands } = fold([
    { ...exec(1, 265, 156, PREAMBLE), process_start_ns: '9000' },
    { ...exec(2, 265, 156, ['/bin/bash', '-c', 'npm test']), process_start_ns: '9000' },
  ]);
  assert.equal(commands[0].event_id, 2, 'the tree keeps a different exec event than the first one...');
  assert.equal(commands[0].process_start_ns, '9000', '...but the same process identity');
});

test('a program that never started is its own failed line under the command that tried it', () => {
  const failed = (id, pid, ppid, argv) => ({ event_id: id, kind: 'exec_failed', pid, ppid, argv, errno: null, timestamp_ns: String(id * 1000), process_start_ns: '5' });
  const { commands } = fold([
    exec(1, 300, 1, ['/bin/bash', '-c', './build.sh && ./missing-tool --flag']),
    exec(2, 301, 300, ['./build.sh']),
    exit(3, 301, 0),
    failed(4, 302, 300, ['./missing-tool', '--flag']),   // the forked child that only tried it
    exit(5, 302, 127),
    exit(6, 300, 127),
  ]);
  assert.deepEqual(commands.map((entry) => [entry.command, entry.exec_failed === true, entry.exit_code]),
    [['./build.sh && ./missing-tool --flag', false, 127], ['./build.sh', false, 0], ['./missing-tool --flag', true, 127]]);
  assert.equal(commands[2].parent_event_id, 1);

  // A process that tries one program, fails, and starts another keeps both lines.
  const again = fold([failed(1, 400, 1, ['/opt/a']), exec(2, 400, 1, ['/usr/bin/b']), exit(3, 400, 0)]).commands;
  assert.deepEqual(again.map((entry) => [entry.command, entry.exec_failed === true, entry.exit_code]), [['/opt/a', true, null], ['/usr/bin/b', false, 0]]);

  // The shell handed exactly the program that is missing: the failure is not folded into the shell.
  const same = fold([exec(1, 500, 1, ['/bin/sh', '-c', './gone']), failed(2, 501, 500, ['./gone']), exit(3, 501, 127), exit(4, 500, 127)]).commands;
  assert.equal(same.filter((entry) => entry.exec_failed).length, 1);
});

test('find names the place it looked under, not the pattern, and says when it deleted', () => {
  const run = (...argv) => describeAll(fold([exec(1, 265, 156, argv), exit(2, 265, 0)]).commands)[0].description;
  // `find -name "*.ts"` searches the current folder; the pattern is not a root.
  assert.equal(run('/bin/bash', '-c', 'find -name "*.ts"'), 'looked for files named *.ts');
  assert.equal(run('/bin/bash', '-c', 'find src -name "*.test.ts"'), 'looked for files named *.test.ts under src');
  // `-delete` is a change to the project, not a look.
  assert.equal(run('/bin/bash', '-c', 'find . -name "*.log" -delete'), 'deleted files named *.log under .');
});

test('a git stash action says what it did, not that changes were set aside', () => {
  // `git stash pop` restores work; reporting it as stashing hides a real step.
  const run = (...argv) => describeAll(fold([exec(1, 265, 156, argv), exit(2, 265, 0)]).commands)[0].description;
  assert.equal(run('/bin/bash', '-c', 'git stash'), 'set the changes aside for later (git stash)');
  assert.equal(run('/bin/bash', '-c', 'git stash pop'), 'brought set-aside changes back (git stash pop)');
  assert.equal(run('/bin/bash', '-c', 'git stash apply'), 'brought set-aside changes back (git stash apply)');
  assert.equal(run('/bin/bash', '-c', 'git stash list'), 'looked at the changes set aside (git stash list)');
  assert.equal(run('/bin/bash', '-c', 'git stash show'), 'looked at the changes set aside (git stash show)');
  assert.equal(run('/bin/bash', '-c', 'git stash drop'), 'discarded set-aside changes (git stash drop)');
  assert.equal(run('/bin/bash', '-c', 'git stash clear'), 'discarded set-aside changes (git stash clear)');
});

test('a redirect into a quoted name describes the whole name, not the opening quote', () => {
  // Claude Code and Codex both hand the shell one string, so a path with a
  // space arrives quoted; the collector records that argv verbatim.
  const run = (...argv) => {
    const { commands } = fold([exec(1, 265, 156, argv), exit(2, 265, 0)]);
    return describeAll(commands)[0].description;
  };
  assert.equal(run('/bin/bash', '-c', 'echo hi > "my report.md"'), 'wrote my report.md');
  assert.equal(run('/bin/bash', '-c', 'printf %s x > "notes with space.txt"'), 'wrote notes with space.txt');
  // A `>` inside the quoted text is text, and the plain and appending forms stay as they were.
  assert.equal(run('/bin/bash', '-c', 'echo "a > b" > out.txt'), 'wrote out.txt');
  assert.equal(run('/bin/bash', '-c', 'echo hi >> log.txt'), 'wrote log.txt');
  assert.equal(run('/bin/bash', '-c', 'echo hi > plain.txt'), 'wrote plain.txt');
});

test('commands longer than 600 chars truncate in prompt input while keeping full keys for cache lookup', () => {
  const prefix = 'custom-runner --flag=' + 'a'.repeat(590);
  const longA = `${prefix} --target=alpha`;
  const longB = `${prefix} --target=beta`;
  assert.ok(longA.length > 600 && longB.length > 600);

  const entryA = { command: longA, description: null, description_source: 'raw' };
  const entryB = { command: longB, description: null, description_source: 'raw' };
  const missing = undescribed([entryA, entryB]);
  const request = describeRequest(missing, 'test-model');

  assert.deepEqual(request.commands, [longA, longB]);
  assert.deepEqual(request.payload.input.split('\n'), [
    `1. ${longA.slice(0, 600)}`,
    `2. ${longB.slice(0, 600)}`,
  ]);

  const cache = new Map();
  const parsed = parseDescriptions('1. ran alpha job\n2. ran beta job', request.commands);
  for (const [command, description] of parsed) cache.set(command, description);

  describeAll([entryA, entryB], (command) => cache.get(command) ?? null);
  assert.equal(entryA.description, 'ran alpha job');
  assert.equal(entryA.description_source, 'model');
  assert.equal(entryB.description, 'ran beta job');
  assert.equal(entryB.description_source, 'model');
  assert.deepEqual(undescribed([entryA, entryB]), []);
});

test('a heredoc only makes a script when an interpreter is what runs it', () => {
  // `git commit -F - <<'E'` and `cat > notes.md <<'E'` carry a heredoc, but the
  // program is being handed data, not a script. They used to be told as "ran an
  // inline git script" / "ran an inline cat script" -- a step that never ran.
  assert.equal(describeCommand("git commit -F - <<'EOF'\nmsg\nEOF"), 'saved the changes as a commit (git commit)');
  assert.equal(describeCommand('cat > notes.md <<\'EOF\'\nhello\nEOF'), 'wrote notes.md');
  assert.equal(describeCommand('cat > "my report.md" <<\'EOF\'\nhello\nEOF'), 'wrote my report.md');
  // An interpreter still reads as a script, and what follows it still counts.
  assert.equal(describeCommand("bash <<'E'\necho hi\nE"), 'ran an inline shell script');
  assert.equal(describeCommand("cat > f <<'E'\nx\nE\nnpm test"), 'wrote f, then ran the test script');
});

test('find says "folders" when -type d is given, not "files"', () => {
  // `-type d` restricts matches to directories; "files" is wrong.
  assert.equal(describeCommand('find . -type d'), 'looked for folders under .');
  assert.equal(describeCommand('find /tmp -type d -name build'), 'looked for folders named build under /tmp');
  assert.equal(describeCommand('find . -type d -delete'), 'deleted folders under .');
  assert.equal(describeCommand('find . -type d -exec rm -rf {} +'), 'looked for folders under ., and ran a command on each');
  // negated or compound type expressions are not restricted to directories: keep "files"
  assert.equal(describeCommand('find . ! -type d'), 'looked for files under .');
  assert.equal(describeCommand('find . -not -type d'), 'looked for files under .');
  assert.equal(describeCommand('find . -type d -o -type f'), 'looked for files under .');
  // -o with a single -type d still creates a compound: the OR branch may match non-dirs
  assert.equal(describeCommand("find . -name '*.log' -o -type d"), 'looked for files named *.log under .');
  assert.equal(describeCommand('find . -type d -name node_modules -prune -o -name "*.ts" -print'), 'looked for files named node_modules under .');
  // -type f (or no type filter) stays as "files"
  assert.equal(describeCommand('find . -type f -name "*.ts"'), 'looked for files named *.ts under .');
  assert.equal(describeCommand("find . -name '*.log'"), 'looked for files named *.log under .');
});

test('find says when it ran a command on each match, not only that it looked', () => {
  // `-delete` was handled, but `-exec` also acts on what it matched. The
  // command inside cannot be settled from the text (`-exec grep -l` only
  // reads), so it is named rather than guessed at.
  assert.equal(describeCommand("find . -name '*.log' -exec rm {} \\;"),
    'looked for files named *.log under ., and ran a command on each');
  assert.equal(describeCommand('find . -type f -exec rm -f {} +'),
    'looked for files under ., and ran a command on each');
  assert.equal(describeCommand("find . -name '*.log' -execdir echo {} \\;"),
    'looked for files named *.log under ., and ran a command on each');
  // A plain find is still only a look.
  assert.equal(describeCommand("find . -name '*.log'"), 'looked for files named *.log under .');
});

test('a leading option is not mistaken for the script a package manager ran', () => {
  // `npm --prefix app run build` is a build in `app`, but the first word after
  // the program was taken as the script, so the step read "ran the --prefix
  // script". Options that take a value carry it along; the script is the first
  // word that is not an option.
  assert.equal(describeCommand('npm --prefix app run build'), 'ran the build script');
  assert.equal(describeCommand('pnpm --filter web test'), 'ran the test script');
  assert.equal(describeCommand('pnpm -F web test'), 'ran the test script');
  assert.equal(describeCommand('yarn -s test'), 'ran the test script');
  assert.equal(describeCommand('npm -w web run lint'), 'ran the lint script');
  // An option with nothing after it names no script, so the command is shown
  // as it was written instead of being called a script.
  assert.equal(describeCommand('npm --version'), null);
  // `-r` is `--recursive` and pnpm's `-w` is `--workspace-root`: both are
  // boolean, so neither takes the next word. Only npm's `-w` names a workspace.
  // Reading them as valued described `pnpm -r test` as nothing at all and
  // `pnpm -w add -D typescript` as "ran the typescript script".
  assert.equal(describeCommand('pnpm -r test'), 'ran the test script');
  assert.equal(describeCommand('pnpm -r build'), 'ran the build script');
  assert.equal(describeCommand('pnpm -w test'), 'ran the test script');
  assert.equal(describeCommand('pnpm -w add -D typescript'), 'installed dependencies');
  assert.equal(describeCommand('pnpm -w run build'), 'ran the build script');
  // npm's `-w` does take a workspace.
  assert.equal(describeCommand('npm -w web test'), 'ran the test script');
  // The shapes that already worked still read the same.
  assert.equal(describeCommand('npm test'), 'ran the test script');
  assert.equal(describeCommand('npm install'), 'installed dependencies');
  assert.equal(describeCommand('npm run build'), 'ran the build script');
  assert.equal(describeCommand('npm exec vitest'), 'ran vitest (via npm exec)');
});
