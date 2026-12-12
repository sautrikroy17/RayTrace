import test from 'node:test';
import assert from 'node:assert/strict';
import { redact } from './redact.mjs';

const PW = 'Xk9vQ2mLp7Rt4wZs';
const GH = 'ghx_Q7mLp2Rt9wZsXk4vB8nT1yR0sD3fGhJ6';

// A secret handed to a command on stdin: what echo/printf prints into the pipe,
// or a `<<<` here-string. Each was stored in full before this change.
const LEAKS = [
  ['echo | docker login --password-stdin', `echo "${PW}" | docker login -u bob --password-stdin ghcr.io`, PW],
  ['printf %s | podman login --password-stdin', `printf '%s' '${PW}' | podman login --username bob --password-stdin quay.io`, PW],
  ['echo -n | gh auth login --with-token', `echo -n ${GH} | gh auth login --with-token`, GH],
  ['echo | helm registry login --password-stdin', `echo ${PW} | helm registry login reg.example -u bob --password-stdin`, PW],
  ['echo | sudo -S', `echo ${PW} | sudo -S apt-get update`, PW],
  ['echo | sudo -u root -S', `echo ${PW} | sudo -u root -S whoami`, PW],
  ['echo | sudo --stdin', `echo ${PW} | sudo --stdin true`, PW],
  ['echo user:password | chpasswd', `echo 'bob:${PW}' | sudo chpasswd`, PW],
  ['echo | passwd --stdin', `echo ${PW} | passwd --stdin bob`, PW],
  ['echo | htpasswd -i', `echo ${PW} | htpasswd -i /etc/nginx/.htpasswd bob`, PW],
  ['echo | gpg --passphrase-fd 0', `echo ${PW} | gpg --batch --passphrase-fd 0 -d f.gpg`, PW],
  ['echo | openssl -pass stdin', `echo ${PW} | openssl enc -d -aes256 -pass stdin -in a.enc`, PW],
  ['printf | docker secret create NAME -', `printf ${PW} | docker secret create db_pw -`, PW],
  ['echo | wrangler secret put', `echo ${PW} | wrangler secret put API_KEY`, PW],
  ['echo | cryptsetup --key-file -', `echo -n ${PW} | cryptsetup luksOpen /dev/sdb1 c --key-file -`, PW],
  ['echo | vault login -', `echo ${PW} | vault login -`, PW],
  ['here-string', `docker login -u bob --password-stdin <<< ${PW}`, PW],
  ['here-string, quoted, no space', `docker login -u bob --password-stdin <<<"${PW}"`, PW],
  ['here-string into docker secret create', `docker secret create s - <<< ${PW}`, PW],
  ['|& pipe', `echo ${PW} |& docker login --password-stdin`, PW],
  ['after another command', `cd app && echo ${PW} | docker login --password-stdin && docker push x`, PW],
  ['quoted value holding ; and |', `echo "a;b|${PW}" | docker login --password-stdin`, PW],
  ['JSON-wrapped', JSON.stringify({ command: `echo "${PW}" | docker login -u bob --password-stdin` }), PW],
  ['reader inside sudo sh -c "…"', `echo "${PW}" | sudo sh -c "docker login --password-stdin"`, PW],
  ['pipeline inside sh -c "…"', `sh -c "echo ${PW} | docker login --password-stdin"`, PW],
];

// Review on #608: grouping a quoted argument after echo/sudo/docker must not
// hide a positional secret inside it (#594 masks these on main).
const QUOTED_COMMANDS = [
  `sudo sh -c "npm config set //reg.example/:_authToken ${PW}"`,
  `docker exec app sh -c "git config --global github.token ${PW}"`,
  `echo "aws configure set aws_secret_access_key ${PW}" >> setup.sh`,
  `podman run img sh -c "htpasswd -b f admin ${PW}"`,
  `openssl version && sudo bash -c 'rclone config update nas pass ${PW}'`,
];

for (const input of QUOTED_COMMANDS) {
  test(`still masks a positional secret quoted after a stdin program: ${input.slice(0, 40)}`, () => {
    const out = redact(input);
    assert.ok(!out.text.includes(PW), out.text);
    assert.equal(out.count, 1);
  });
}

for (const [name, input, secret] of LEAKS) {
  test(`masks what is fed on stdin: ${name}`, () => {
    const out = redact(input).text;
    assert.ok(!out.includes(secret), out);
    assert.match(out, /\[REDACTED:secret\]/);
  });
}

test('keeps the command, the user and the quotes', () => {
  assert.equal(redact(`echo "${PW}" | docker login -u bob --password-stdin ghcr.io`).text,
    'echo "[REDACTED:secret]" | docker login -u bob --password-stdin ghcr.io');
  assert.equal(redact(`echo 'bob:${PW}' | sudo chpasswd`).text, "echo 'bob:[REDACTED:secret]' | sudo chpasswd");
  assert.equal(redact(`cd app && echo ${PW} | docker login --password-stdin && docker push x`).text,
    'cd app && echo [REDACTED:secret] | docker login --password-stdin && docker push x');
  assert.equal(redact(`docker login --password-stdin <<< ${PW}`).count, 1);
});

// Not a literal secret, or not fed to a command that reads one: unchanged.
const READABLE = [
  'echo $PW | docker login -u bob --password-stdin',
  'echo "$GHCR_TOKEN" | docker login ghcr.io -u bob --password-stdin',
  "printf '%s\\n' \"$PW\" | docker login --password-stdin",
  'aws ecr get-login-password | docker login --username AWS --password-stdin 1234.dkr.ecr.eu-west-1.amazonaws.com',
  'cat ~/pw.txt | docker login --password-stdin',
  'echo `cat pw.txt` | docker login --password-stdin',
  'echo $(pass show registry) | docker login --password-stdin',
  'docker login --password-stdin <<< "$PW"',
  'echo hello world | grep world',
  'echo building || docker login --password-stdin',
  'echo done; docker login --password-stdin',
  'echo y | sudo apt-get install foo',
  'echo hi | sudo -u bob tee notes.txt',
  'echo changeme | sudo -S true',
  "echo 'bob' | chpasswd",
  'docker secret create s ./pw.txt',
  'echo ok | gpg --list-keys',
  'printf "%s\\n" a b | sort',
];

for (const input of READABLE) {
  test(`leaves alone: ${input}`, () => {
    assert.equal(redact(input).text, input);
  });
}

test('masking is idempotent and counted once', () => {
  for (const [, input] of LEAKS) {
    const once = redact(input);
    assert.equal(redact(once.text).text, once.text);
    assert.equal(redact(once.text).count, 0);
  }
});

test('long pipelines stay fast', () => {
  const line = 'echo a | '.repeat(40000) + 'docker login --password-stdin';
  const started = process.hrtime.bigint();
  redact(line);
  assert.ok(Number(process.hrtime.bigint() - started) / 1e6 < 2000);
  for (const word of ['openssl ', 'sudo ', 'docker ']) {
    const repeated = word.repeat(60000) + '| sudo -S true';
    const t1 = process.hrtime.bigint();
    redact(repeated);
    assert.ok(Number(process.hrtime.bigint() - t1) / 1e6 < 2000, word);
  }
  const wide = 'echo ' + 'x '.repeat(80000) + '| sudo -S true';
  const t2 = process.hrtime.bigint();
  redact(wide);
  assert.ok(Number(process.hrtime.bigint() - t2) / 1e6 < 2000);
});
