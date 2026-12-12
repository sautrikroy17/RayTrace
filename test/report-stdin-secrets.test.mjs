import test from 'node:test';
import assert from 'node:assert/strict';
import { formatReport, redactSecrets } from '../src/report.mjs';

const PW = 'Xk9vQ2mLp7Rt4wZs';
const GH = 'ghx_Q7mLp2Rt9wZsXk4vB8nT1yR0sD3fGhJ6';

test('report masks secrets piped on stdin or fed via here-strings to stdin readers', () => {
  const cases = [
    `echo "${PW}" | docker login -u bob --password-stdin ghcr.io`,
    `echo -n ${GH} | gh auth login --with-token`,
    `echo ${PW} | sudo -S apt-get update`,
    `echo 'bob:${PW}' | sudo chpasswd`,
    `docker login -u bob --password-stdin <<< ${PW}`,
    `sh -c "echo ${PW} | docker login --password-stdin"`,
  ];
  for (const command of cases) {
    const { text, count } = redactSecrets(command);
    assert.ok(!text.includes(PW) && !text.includes(GH), `secret leaked: ${text}`);
    assert.ok(text.includes('[REDACTED]'), text);
    assert.equal(count, 1, command);
    const second = redactSecrets(text);
    assert.equal(second.text, text);
    assert.equal(second.count, 0);
  }

  const md = formatReport({
    id: 'tr-stdin-report',
    status: 'completed',
    model: 'gpt-5',
    requests: [],
    callVerifications: [
      { kind: 'command', exit_code: 0, proposed: `echo ${PW} | docker login --password-stdin`, verified: true },
    ],
  });
  assert.ok(!md.includes(PW));
  assert.ok(md.includes('[REDACTED]'));
});

test('report leaves non-literal env references and ordinary pipes readable', () => {
  for (const command of [
    'echo $PW | docker login -u bob --password-stdin',
    'aws ecr get-login-password | docker login --username AWS --password-stdin 1234.dkr.ecr.eu-west-1.amazonaws.com',
    'cat ~/pw.txt | docker login --password-stdin',
  ]) {
    const { text, count } = redactSecrets(command);
    assert.equal(text, command);
    assert.equal(count, 0, command);
  }
});
