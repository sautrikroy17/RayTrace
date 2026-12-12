// `curl -u user:password` is masked only when `curl` is the first word of a
// command. Run it through anything that wraps a command -- an absolute path, a
// `time`, an `xargs`, an `env`, a `nohup` -- and both the stored trace and the
// report kept the password readable, while the same pair one word earlier was
// masked. An agent runs `time curl` and `/usr/bin/curl` constantly.
import test from 'node:test';
import assert from 'node:assert/strict';
import { redact } from '../proxy/redact.mjs';
import { redactSecrets } from '../src/report.mjs';

// Built from parts, like the other redaction tests.
const PASSWORD = 'Tr0ub4dor3' + 'xLongerPw';

const MASKED = [
  ['an absolute path', '/usr/bin/curl'],
  ['a wrapper binary directory', '/bin/curl'],
  ['time', 'time curl'],
  ['xargs', 'xargs curl'],
  ['nohup', 'nohup curl'],
  ['env with a setting', 'env FOO=1 curl'],
  ['sudo with flags', 'sudo -E curl'],
  ['a .exe suffix', 'curl.exe'],
  ['a quoted program name', '"curl"'],
  ['a quoted Windows path', '"C:\\tools\\curl.exe"'],
  ['nice with a level', 'nice -n 5 curl'],
];

for (const [name, program] of MASKED) {
  test(`masks a password behind curl reached through ${name}`, () => {
    const command = `${program} -u deploy:${PASSWORD} https://api.internal/x`;
    const canonical = redact(command);
    assert.ok(!canonical.text.includes(PASSWORD), `canonical leaked: ${canonical.text}`);
    assert.ok(canonical.text.includes('deploy:[REDACTED:authorization]'), canonical.text);
    const report = redactSecrets(command);
    assert.ok(!report.text.includes(PASSWORD), `report leaked: ${report.text}`);
    assert.ok(report.text.includes('deploy:[REDACTED]'), report.text);
  });
}

// What the masking hides, it must not widen: `-u` on anything that is not
// curl/wget still names a user and a group, and a password is only a password
// where `curl` is the command being run.
test('a -u pair on another program stays readable', () => {
  for (const command of [
    'docker run -u 1000:1000 node:22 npm test',
    'podman run --user me:me img',
    'git -C repo commit -u root:root',
    'mkdir -p src/components',
  ]) {
    assert.equal(redact(command).text, command, command);
    assert.equal(redactSecrets(command).text, command, command);
  }
});

// A word that merely ends in `curl` is not curl.
test('a program whose name ends in curl is not curl', () => {
  const command = 'uncurl -u me:pw https://x/y';
  assert.equal(redact(command).text, command);
});
