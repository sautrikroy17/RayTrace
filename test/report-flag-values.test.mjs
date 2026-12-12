// Some commands write a secret on the command line behind a flag whose name
// says nothing about being one: `_authToken` is named by the registry it
// belongs to, `gh secret set` calls the value a body. The report scanner keeps
// a value when the flag's name does not look like a secret, so these reached
// the exports and the pull-request comment `raytrace report` posts readable.
// The stored trace masks them (proxy/redact.mjs keeps a per-command rule for
// each), so only the report text was affected.
import test from 'node:test';
import assert from 'node:assert/strict';
import { redactSecrets } from '../src/report.mjs';

const TOKEN = 'npm_Tr0ub4dor3' + 'xYz12';
const PASSWORD = 'Tr0ub4dor3' + 'x';
const GH = 'S3cr3tP4ss' + 'w0rd';

test('a secret behind a flag whose name does not say so is masked', () => {
  for (const [command, expected] of [
    [`npm config set //registry.npmjs.org/:_authToken ${TOKEN}`, 'npm config set //registry.npmjs.org/:_authToken [REDACTED]'],
    [`yarn config set //registry.npmjs.org/:_authToken ${TOKEN}`, 'yarn config set //registry.npmjs.org/:_authToken [REDACTED]'],
    [`redis-cli --pass ${PASSWORD} ping`, 'redis-cli --pass [REDACTED] ping'],
    [`gh secret set NPM_TOKEN --body ${GH}`, 'gh secret set NPM_TOKEN --body [REDACTED]'],
    [`gh variable set X --body ${GH}`, 'gh variable set X --body [REDACTED]'],
    // The command may sit after another one on the same line: the anchor is a
    // command boundary, not the start of the line.
    [`cd app && gh secret set NPM_TOKEN --body ${GH}`, 'cd app && gh secret set NPM_TOKEN --body [REDACTED]'],
    [`export GH_REPO=o/r; gh variable set X --body ${GH}`, 'export GH_REPO=o/r; gh variable set X --body [REDACTED]'],
  ]) {
    const { text } = redactSecrets(command);
    for (const secret of [TOKEN, PASSWORD, GH]) assert.ok(!text.includes(secret), `leaked: ${text}`);
    assert.equal(text, expected, command);
  }
});

// The masked value ends with its own command.
test('a later command on the same line keeps its own flags', () => {
  for (const [command, expected] of [
    [`npm config set //r/:_authToken ${TOKEN} && git commit -a`, 'npm config set //r/:_authToken [REDACTED] && git commit -a'],
    [`gh secret set X --body ${GH}; ls -a`, 'gh secret set X --body [REDACTED]; ls -a'],
    [`gh secret set X --body ${GH} | tee log`, 'gh secret set X --body [REDACTED] | tee log'],
  ]) {
    assert.equal(redactSecrets(command).text, expected, command);
  }
});

// The names these flags share with ordinary uses stay readable: reading the
// key writes nothing, and prose is not a secret.
test('ordinary uses of the same words stay readable', () => {
  for (const command of [
    'gh release create v1.0.0 --notes-file notes.md',
    'gh pr create --body "Fix the redactor"',
    'aws ec2 run-instances --body-file in.json',
    'sort -k 2 -t , data.csv',
    'grep _authToken ~/.npmrc',
    'npm config get //registry.npmjs.org/:_authToken',
    'echo _authToken',
  ]) {
    assert.equal(redactSecrets(command).text, command, command);
  }
});
