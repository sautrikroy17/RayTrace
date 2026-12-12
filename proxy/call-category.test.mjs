import test from 'node:test';
import assert from 'node:assert/strict';

import { callCategory, shellCategory } from './call-category.mjs';

/** The category a shell command is given, or null when none is placed. */
const categoryOf = (command) => callCategory('Bash', { command })?.category ?? null;

test('plain > writes and >> appends', () => {
  assert.equal(shellCategory('echo hi > a.txt'), 'write');
  assert.equal(shellCategory('echo hi >> a.txt'), 'edit');
});

test('&> and &>> redirect stdout+stderr to a file, so they write and append too', () => {
  // These used to fall through to `run`: the redirect regex excluded a `>`
  // preceded by `&`, so the file write was never recognized.
  assert.equal(shellCategory('echo hi &> a.txt'), 'write');
  assert.equal(shellCategory('echo hi &>> a.txt'), 'edit');
  assert.equal(shellCategory('npm run build &> build.log'), 'write');
});

test('descriptor duplication and /dev targets are not file writes', () => {
  assert.equal(shellCategory('ls &> /dev/null'), 'search');
  assert.equal(shellCategory('foo 2>&1'), null);
  assert.equal(shellCategory('cat x >&2'), 'read');
});

test("npm's own verbs are placed instead of going to Jev", () => {
  // These were all VAGUE -> `category: null`, so the line went to Jev and the
  // dashboard's Tool column showed a bare "Bash".
  for (const sub of ['audit', 'ls', 'outdated', 'view', 'info', 'why', 'doctor']) {
    assert.equal(callCategory('Bash', { command: `npm ${sub}` }).category, 'read', `npm ${sub}`);
  }
  for (const sub of ['publish', 'unpublish', 'deprecate', 'init', 'version']) {
    assert.equal(callCategory('Bash', { command: `npm ${sub}` }).category, 'write', `npm ${sub}`);
  }
  // Arguments do not change the verb.
  assert.equal(callCategory('Bash', { command: 'npm ls --depth=0' }).category, 'read');
  assert.equal(callCategory('Bash', { command: 'npm audit --json' }).category, 'read');
});

test('the package-manager behaviour that already worked is unchanged', () => {
  assert.equal(callCategory('Bash', { command: 'npm test' }).category, 'test');
  assert.equal(callCategory('Bash', { command: 'npm run build' }).category, 'build');
  assert.equal(callCategory('Bash', { command: 'npm install' }).category, 'build');
  assert.equal(callCategory('Bash', { command: 'npm ci' }).category, 'build');
  assert.equal(callCategory('Bash', { command: 'yarn build' }).category, 'build');
  // A script run through npm still takes the script's own category.
  assert.equal(callCategory('Bash', { command: 'npm run lint' }).category, 'test');
});

test('npm decides config, cache and pkg by the noun after them', () => {
  // `npm config set registry ...` edits the user's ~/.npmrc. Deciding from
  // `config` alone reported it as a read.
  assert.equal(categoryOf('npm config set registry https://registry.npmjs.org'), 'write');
  assert.equal(categoryOf('npm config delete some-key'), 'write');
  assert.equal(categoryOf('npm config edit'), 'write');
  assert.equal(categoryOf('npm cache clean --force'), 'write');
  assert.equal(categoryOf('npm pkg set name=example'), 'write');
  // Reading is still reading.
  assert.equal(categoryOf('npm config get registry'), 'read');
  assert.equal(categoryOf('npm config list'), 'read');
});

test('npm pack writes: it builds a tarball in the working directory', () => {
  assert.equal(categoryOf('npm pack'), 'write');
  assert.equal(categoryOf('npm pack --dry-run'), 'write');
});

test("npm's verbs are not applied to yarn, pnpm or bun", () => {
  // Those three run a package script named without `run`, so `yarn version`
  // runs the project's version script. Applying npm's vocabulary to them made
  // `yarn version` read as a publish.
  for (const command of ['yarn version', 'yarn docs', 'pnpm search', 'bun search', 'yarn publish']) {
    assert.notEqual(categoryOf(command), 'write', `${command} was treated as an npm verb`);
  }
});

test('npm audit fix repairs the tree, so it builds; a bare audit reads', () => {
  // `audit` was in the read list, so `npm audit fix` — which rewrites
  // package-lock.json and node_modules — reported as a read. It is decided by
  // the word after it, like `config`.
  assert.equal(categoryOf('npm audit'), 'read');
  assert.equal(categoryOf('npm audit --json'), 'read');
  assert.equal(categoryOf('npm audit fix'), 'build');
  assert.equal(categoryOf('npm audit fix --force'), 'build');
});

test('infrastructure commands are placed instead of left to Jev', () => {
  // The bug: every one of these was `null`.
  for (const command of [
    'terraform plan', 'terraform apply', 'terraform init',
    'kubectl apply -f deploy.yaml', 'kubectl get pods',
    'helm install release chart', 'aws s3 ls', 'gcloud auth login',
    'ansible-playbook site.yml', 'pulumi up',
  ]) {
    assert.notEqual(categoryOf(command), null, `${command} was left unplaced`);
  }
});

test('a plan or a list reads, an apply or a deploy writes', () => {
  // The distinction a reviewer acts on: one of these changes production.
  assert.equal(categoryOf('terraform plan'), 'read');
  assert.equal(categoryOf('terraform apply'), 'write');
  assert.equal(categoryOf('kubectl get pods'), 'read');
  assert.equal(categoryOf('kubectl describe pod web'), 'read');
  assert.equal(categoryOf('kubectl logs web'), 'read');
  assert.equal(categoryOf('kubectl apply -f deploy.yaml'), 'write');
  assert.equal(categoryOf('kubectl delete pod web'), 'write');
  assert.equal(categoryOf('helm install release chart'), 'write');
});

test('deploy CLIs write, and a bare invocation only runs', () => {
  for (const command of ['vercel deploy', 'netlify deploy --prod', 'wrangler deploy', 'fly deploy']) {
    assert.equal(categoryOf(command), 'write', command);
  }
  // Nothing to deploy: the tool's own prompt, not a change.
  assert.equal(categoryOf('vercel'), 'run');
});

test('an infrastructure verb this file does not name falls back to run, never null', () => {
  // A provider's own subcommands come and go; an unnamed one must still be
  // placed, because `null` is what put the line to Jev in the first place.
  for (const command of ['gcloud auth login', 'terraform init', 'pulumi up']) {
    assert.equal(categoryOf(command), 'run', command);
  }
  // Corrigible by review, both now placed by their real verb: `sync` uploads,
  // so it writes, and `list` reads.
  assert.equal(categoryOf('aws s3 sync . s3://bucket'), 'write');
  assert.equal(categoryOf('az group list'), 'read');
});

test('the commands that already worked are unchanged', () => {
  // A guard against this rule swallowing what the earlier rules placed.
  assert.equal(categoryOf('npm test'), 'test');
  assert.equal(categoryOf('npm run build'), 'build');
  assert.equal(categoryOf('git status'), 'git');
  assert.equal(categoryOf('rm -rf node_modules'), 'delete');
  assert.equal(categoryOf('cat package.json'), 'read');
  assert.equal(categoryOf('grep -r TODO src'), 'search');
  assert.equal(categoryOf('curl https://example.com'), 'web');
  assert.equal(categoryOf('node app.mjs'), 'run');
  assert.equal(categoryOf('cargo test'), 'test');
});

test('a line of several parts still takes its most consequential one', () => {
  // `delete` outranks everything, and an edit outranks a read.
  assert.equal(categoryOf('cd app && terraform plan && rm -rf .terraform'), 'delete');
  assert.equal(categoryOf('terraform plan && terraform apply'), 'write');
  assert.equal(categoryOf('kubectl get pods && kubectl apply -f x.yaml'), 'write');
});

test('the infra rule does not disturb what the earlier rules already placed', () => {
  // Every one of these is answered before the new rule is reached. Pinned
  // because a set added in the wrong place would swallow them: a quiet line
  // is still `run` rather than being re-read as an infra invocation.
  assert.equal(categoryOf('cd /app'), 'run');
  assert.equal(categoryOf('pwd'), 'run');
  assert.equal(categoryOf('echo hello'), 'run');
  assert.equal(categoryOf('sleep 1'), 'run');
});

test('a flag and its value are not the command verb', () => {
  // `kubectl -n prod delete pod x` took `-n` as the verb and came back `run`;
  // the same shape broke `terraform -chdir`, `aws --profile` and `--context`.
  assert.equal(categoryOf('kubectl -n prod delete pod x'), 'write');
  assert.equal(categoryOf('kubectl -n prod get pods'), 'read');
  assert.equal(categoryOf('kubectl --context prod apply -f x.yaml'), 'write');
  assert.equal(categoryOf('terraform -chdir=infra apply'), 'write');
  assert.equal(categoryOf('terraform -chdir=infra plan'), 'read');
  // A flag that carries its value inline must not swallow the verb.
  assert.equal(categoryOf('kubectl -f nginx.yaml apply'), 'write');
});

test('a cloud CLI takes its action from its last verb, not its first word', () => {
  // `aws`, `gcloud` and `az` name a service first (`s3`, `compute`, `vm`), so
  // the first word said nothing and every delete read as `run`.
  assert.equal(categoryOf('aws s3 rm s3://bucket/key'), 'write');
  assert.equal(categoryOf('aws s3 ls'), 'read');
  assert.equal(categoryOf('gcloud compute instances delete instance-1'), 'write');
  assert.equal(categoryOf('gcloud compute instances list'), 'read');
  assert.equal(categoryOf('az vm delete --name web'), 'write');
  assert.equal(categoryOf('az group list'), 'read');
  // A profile before the service does not change it.
  assert.equal(categoryOf('aws --profile prod s3 rm s3://bucket/key'), 'write');
});

test('a deploy CLI reads when its verb reads', () => {
  // Everything with a first word was a write, so `vercel logs` and `fly status`
  // claimed to change production while only reading it.
  for (const command of ['vercel logs', 'fly status', 'netlify status', 'wrangler tail']) {
    assert.equal(categoryOf(command), 'read', command);
  }
  for (const command of ['vercel deploy', 'fly deploy', 'netlify deploy --prod']) {
    assert.equal(categoryOf(command), 'write', command);
  }
  assert.equal(categoryOf('vercel'), 'run');
});

test('terraform state is decided by its second word', () => {
  // `state list` and `state show` only look; `state rm`, `state mv` and
  // `state push` change what Terraform remembers, so they write.
  assert.equal(categoryOf('terraform state list'), 'read');
  assert.equal(categoryOf('terraform state show aws_instance.web'), 'read');
  assert.equal(categoryOf('terraform state rm aws_instance.web'), 'write');
  assert.equal(categoryOf('terraform state mv a b'), 'write');
  assert.equal(categoryOf('terraform state push state.tfstate'), 'write');
});

test('the infrastructure commands the original PR placed still place the same', () => {
  // The commands the first version got right, which these corrections must not
  // disturb.
  assert.equal(categoryOf('terraform plan'), 'read');
  assert.equal(categoryOf('terraform apply'), 'write');
  assert.equal(categoryOf('terraform init'), 'run');
  assert.equal(categoryOf('kubectl get pods'), 'read');
  assert.equal(categoryOf('kubectl apply -f deploy.yaml'), 'write');
  assert.equal(categoryOf('helm install release chart'), 'write');
});

test('a boolean flag does not swallow the verb after it', () => {
  // Every flag took the next word as its value, so `helm --debug upgrade app
  // ./chart` lost `upgrade` and read as `run`. Only flags that take a value do.
  assert.equal(categoryOf('helm --debug upgrade app ./chart'), 'write');
  assert.equal(categoryOf('helm --debug upgrade app ./chart --install'), 'write');
  // A flag whose value really is the next word still skips it.
  assert.equal(categoryOf('kubectl --kubeconfig /tmp/k get pods'), 'read');
  assert.equal(categoryOf('terraform -chdir=infra apply'), 'write');
});

test('a hyphenated cloud action is read by its segments', () => {
  // `aws ec2 terminate-instances` names one action in one word, and neither
  // set matched it whole, so it stayed `run` while killing instances.
  assert.equal(categoryOf('aws ec2 terminate-instances --instance-ids i-1'), 'write');
  assert.equal(categoryOf('aws ec2 stop-instances --instance-ids i-1'), 'write');
  assert.equal(categoryOf('aws ec2 describe-instances'), 'read');
  assert.equal(categoryOf('aws s3api delete-object --bucket b --key k'), 'write');
  assert.equal(categoryOf('aws s3api list-buckets'), 'read');
});

test('a deploy CLI falls back to run, not write', () => {
  // The final return was `write`, so `wrangler dev`, `vercel dev`, `sam build`
  // and `vercel --prod` all claimed to change production. A reader trusts
  // `write` to mean something happened.
  for (const command of ['wrangler dev', 'vercel dev', 'netlify dev', 'sam build', 'vercel --prod', 'wrangler whoami']) {
    assert.notEqual(categoryOf(command), 'write', `${command} claimed a change`);
  }
  // The verbs that do change something still write.
  assert.equal(categoryOf('vercel deploy'), 'write');
  assert.equal(categoryOf('fly deploy'), 'write');
});

test('kubectl exec runs a command in a pod, which is not a change to it', () => {
  assert.equal(categoryOf('kubectl exec -it web -- sh'), 'run');
  assert.equal(categoryOf('kubectl apply -f deploy.yaml'), 'write');
});

test('an infrastructure CLI asked about itself is not a step', () => {
  // `terraform --version` came back `run`: nothing was found, but the part had
  // already been counted as work.
  assert.equal(categoryOf('terraform --version'), 'unsure');
  assert.equal(categoryOf('kubectl --help'), 'unsure');
});

test('every other program is left exactly as it was', () => {
  // Uncounting this for every program changed shellParts globally and took
  // `python --version`, `node --version` and `git --version` from `run` to
  // `unsure`, which is a decision about categories and dataset exports for
  // commands this change is not about. None of these may move.
  for (const command of ['python --version', 'git --version', 'node --version', 'docker --version',
    'cat --help', 'cd /app', 'echo hi', 'pwd', 'sleep 1']) {
    assert.equal(categoryOf(command), 'run', `${command} moved`);
  }
});

test('the aws verbs that write are writes', () => {
  // `put-object`, `put-bucket-policy` and `put-parameter` were the most common
  // aws writes and all came back `run`.
  for (const command of [
    'aws s3api put-object --bucket b --key k --body f',
    'aws s3api put-bucket-policy --bucket b',
    'aws ssm put-parameter --name n --value v',
    'aws ec2 enable-vgw-route-propagation',
    'aws sqs send-message --queue q',
    'aws s3api copy-object --bucket b',
  ]) assert.equal(categoryOf(command), 'write', command);
  // Reading still reads.
  for (const command of ['aws s3api get-object --bucket b', 'aws s3api list-objects --bucket b', 'aws s3 ls']) {
    assert.equal(categoryOf(command), 'read', command);
  }
});

test('PowerShell cmdlets and their aliases are placed like the POSIX commands they match', () => {
  const cases = [
    ['Get-Content src/app.ts', 'read'], ['gc package.json', 'read'],
    ['Get-ChildItem -Recurse -Filter *.ts', 'search'], ['dir', 'search'], ['gci src', 'search'],
    ['Select-String -Pattern TODO -Path src/*.ts', 'search'], ['findstr /s TODO *.js', 'search'],
    ['Set-Content -Path out.txt -Value hi', 'write'], ['New-Item -ItemType Directory build', 'write'], ['Copy-Item a.txt b.txt', 'write'],
    ['Add-Content -Path log.txt -Value line', 'edit'], ['Clear-Content log.txt', 'edit'],
    ['Remove-Item -Recurse -Force build', 'delete'], ['ri build -Recurse', 'delete'], ['del a.txt', 'delete'],
    ['Move-Item a.txt b.txt', 'delete'], ['Rename-Item a.txt b.txt', 'delete'],
    ['Invoke-WebRequest https://example.com', 'web'], ['iwr https://example.com -OutFile x', 'web'], ['irm https://api.example.com', 'web'],
    ['Start-Process notepad', 'run'],
  ];
  for (const [command, category] of cases) assert.equal(shellCategory(command), category, command);
  // PowerShell is case-insensitive.
  assert.equal(shellCategory('remove-item build'), 'delete');
  assert.equal(shellCategory('GET-CONTENT a.txt'), 'read');
});

test('a Remove-Item anywhere on a PowerShell line makes it a delete', () => {
  assert.equal(shellCategory('Set-Location app; Get-Content a.txt; Remove-Item b.txt'), 'delete');
  assert.equal(shellCategory('Get-ChildItem *.log | ForEach-Object { Remove-Item $_ }'), 'delete');
  assert.equal(shellCategory('Get-ChildItem *.log | % { Remove-Item $_.FullName }'), 'delete');
  assert.equal(shellCategory('iex "Remove-Item build -Recurse"'), 'delete');
});

test('powershell, pwsh and cmd wrappers are decided by the command they run', () => {
  assert.equal(shellCategory('powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-Item -Recurse build"'), 'delete');
  assert.equal(shellCategory('pwsh -c Get-Content README.md'), 'read');
  assert.equal(shellCategory('powershell.exe Get-ChildItem'), 'search');
  assert.equal(shellCategory('cmd /c del /q build\\out.txt'), 'delete');
  assert.equal(shellCategory('C:\\Windows\\System32\\cmd.exe /c dir /s'), 'search');
  // A script file or an encoded command ran something the text does not name.
  assert.equal(shellCategory('powershell -File .\\deploy.ps1'), 'run');
  assert.equal(shellCategory('pwsh -EncodedCommand ZQBjAGgAbwA='), 'run');
  // Argument arrays, as Codex sends them.
  const arrayOf = (command) => callCategory('exec_command', JSON.stringify({ command }))?.category ?? null;
  assert.equal(arrayOf(['powershell.exe', '-Command', 'Remove-Item -Recurse build']), 'delete');
  assert.equal(arrayOf(['pwsh', '-NoProfile', '-Command', 'Get-Content a.txt']), 'read');
  assert.equal(arrayOf(['cmd.exe', '/c', 'del a.txt']), 'delete');
  // Claude Code's PowerShell tool.
  assert.equal(callCategory('PowerShell', { command: 'Get-Content src/app.ts' }).category, 'read');
  assert.equal(callCategory('PowerShell', JSON.stringify({ command: 'Remove-Item -Recurse dist' })).category, 'delete');
});

test('PowerShell output redirects, assignments and pipeline filters', () => {
  assert.equal(shellCategory('Get-Content a.txt | Out-File b.txt'), 'write');
  assert.equal(shellCategory('Get-Content a.txt | Out-File -Append b.txt'), 'edit');
  assert.equal(shellCategory('Get-Content a.txt | Tee-Object -FilePath b.txt'), 'write');
  // `> $null` and cmd's `> nul` discard output like `> /dev/null`.
  assert.equal(shellCategory('npm test > $null'), 'test');
  assert.equal(shellCategory('dir > nul'), 'search');
  // An assignment is decided by the command on its right.
  assert.equal(shellCategory('$files = Get-ChildItem -Recurse'), 'search');
  assert.equal(shellCategory('$env:CI="1"; npm test'), 'test');
  // Filters and prints add nothing of their own.
  assert.equal(shellCategory('Get-ChildItem | Select-Object Name | Sort-Object Name'), 'search');
  assert.equal(shellCategory('Write-Host done'), 'run');
});

test('a backslash-escaped or .exe-suffixed program is the same program', () => {
  assert.equal(shellCategory('\\rm -rf build'), 'delete');
  assert.equal(shellCategory('git.exe status'), 'git');
  assert.equal(shellCategory('node.exe --test'), 'test');
});

test('a named file tool is placed by what it does, not just its name', () => {
  // `str_replace_editor` covers reads and writes under one name, so the
  // command decides. `create_file` was unplaced, which made it invisible to
  // anything that keys on the category (#553 review).
  assert.equal(callCategory('str_replace_editor', { command: 'view', path: 'a.js' }).category, 'read');
  assert.equal(callCategory('str_replace_editor', { command: 'create', path: 'a.js' }).category, 'write');
  assert.equal(callCategory('str_replace_editor', { command: 'str_replace', path: 'a.js' }).category, 'edit');
  assert.equal(callCategory('create_file', { path: 'a.js' }).category, 'write');
  assert.equal(callCategory('write_file', { path: 'a.js' }).category, 'write');
  assert.equal(callCategory('edit_file', { path: 'a.js' }).category, 'edit');
  assert.equal(callCategory('Edit', { file_path: 'a.js' }).category, 'edit');
  assert.equal(callCategory('Write', { file_path: 'a.js' }).category, 'write');
  // A read tool is still a read, whatever its arguments look like.
  assert.equal(callCategory('view_image', { path: 'a.png' }).category, 'read');
});

test('wrapper flags on sudo, env, timeout, and package managers do not hide the real command', () => {
  assert.equal(categoryOf('sudo -u node rm -rf dist'), 'delete');
  assert.equal(categoryOf('sudo -E npm test'), 'test');
  assert.equal(categoryOf('env -u DEBUG git push'), 'git');
  assert.equal(categoryOf('timeout -k 5s 30s pytest'), 'test');
  assert.equal(categoryOf('nice -n 10 npm run build'), 'build');
  assert.equal(categoryOf('pnpm --filter web test'), 'test');
  assert.equal(categoryOf('pnpm -F @app/web build'), 'build');
  assert.equal(categoryOf('npm --prefix app run build'), 'build');
  assert.equal(categoryOf('yarn --cwd app test'), 'test');
  assert.equal(categoryOf('bash -eo pipefail -c "npm test"'), 'test');
  assert.equal(categoryOf('bash script.sh -c'), 'run');
});
