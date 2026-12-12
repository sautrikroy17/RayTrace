"""The sandbox core library (core/): limits, container config, releases, the
command line's extension points. Docker is never called: subprocess is mocked.

Run: python3 -B -m unittest discover -s worker/sandbox -p 'test_*.py'"""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import core
from core import mechanics, release
import engine
import network

SID = 'rtp-' + 'a' * 32
FORK = 'rtf-' + 'b' * 32


class VersionTests(unittest.TestCase):
    def test_versions_are_integers_and_the_package_version_is_read(self):
        self.assertEqual(core.CORE_API, 2)
        self.assertIsInstance(core.EVIDENCE_SCHEMA, int)
        package = json.loads((Path(__file__).resolve().parent.parent.parent / 'package.json').read_text())
        self.assertEqual(core.version(), package['version'])


class LimitsTests(unittest.TestCase):
    def test_limits_become_docker_arguments(self):
        self.assertEqual(mechanics.Limits(cpus='4', memory='8g', pids=1024, tmp='2g').args(),
                         ['--memory=8g', '--cpus=4', '--pids-limit=1024', '--tmpfs=/tmp:rw,nosuid,nodev,exec,size=2g'])

    def test_default_limits_are_todays(self):
        self.assertEqual(mechanics.DEFAULT_LIMITS.args(),
                         ['--memory=2g', '--cpus=2', '--pids-limit=256', '--tmpfs=/tmp:rw,nosuid,nodev,exec,size=512m'])

    def test_anything_that_could_add_an_argument_is_refused(self):
        for bad in ({'cpus': '2 --privileged'}, {'memory': '2g,'}, {'pids': 0}, {'tmp': '1g;rm'}):
            with self.assertRaises(ValueError):
                mechanics.Limits(**bad)


class ContainerTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(mechanics, 'bridge', return_value='http://172.30.60.1:8799')
        patch.start()
        self.addCleanup(patch.stop)

    def test_projects_and_forks_get_one_configuration(self):
        project = mechanics.container_args(SID, ['--label', 'x=1'], image_name='img:1')
        self.assertIn('--runtime=raytace-gvisor', project)
        self.assertIn('--cap-drop=ALL', project)
        self.assertIn('--network=raytace-egress', project)
        self.assertIn('--user=1000:1000', project)
        self.assertEqual(project[-2:], ['img:1', 'infinity'])
        self.assertIn('RAYTRACE_SESSION=' + SID, project)
        fork = mechanics.container_args(FORK, ['--label', 'x=1'], image_name='img:1')
        strip = lambda args, name: [a.replace(name, 'ID') for a in args]
        self.assertEqual(strip(project, SID), strip(fork, FORK))

    def test_given_limits_are_applied(self):
        args = mechanics.container_args(SID, [], mechanics.Limits(cpus='1', memory='2g', pids=256, tmp='512m'), 'img')
        self.assertIn('--cpus=1', args)
        self.assertNotIn('--cpus=2', args)

    def test_image_is_the_active_releases_then_the_built_one_then_the_old_name(self):
        with tempfile.TemporaryDirectory() as folder:
            image_file = Path(folder) / 'image'
            with mock.patch.object(mechanics, 'IMAGE_FILE', image_file), mock.patch.object(release, 'active', return_value=None):
                self.assertEqual(mechanics.image(), 'raytace-gvisor-agent')
                image_file.write_text('raytace-gvisor-agent:0.18.0\n')
                self.assertEqual(mechanics.image(), 'raytace-gvisor-agent:0.18.0')
                image_file.write_text('bad name; rm -rf /\n')
                self.assertEqual(mechanics.image(), 'raytace-gvisor-agent')
            with mock.patch.object(release, 'active', return_value={'id': 'f' * 16, 'image': 'raytrace-sandbox:' + 'f' * 16}):
                self.assertEqual(mechanics.image(), 'raytrace-sandbox:' + 'f' * 16)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        self.current = self.root / 'current'
        self.lock_path = self.root / 'release.lock'

    def stage(self, rid):
        directory = self.root / 'releases' / rid
        directory.mkdir(parents=True)
        (directory / 'release.json').write_text(json.dumps({'id': rid, 'image': 'raytrace-sandbox:' + rid}))
        return directory

    def test_no_releases_means_none_active(self):
        self.assertIsNone(release.active(self.current))

    def test_activation_switches_the_symlink_and_restarts(self):
        restarted = []
        first = self.stage('a' * 16)
        release.activate(first, lambda: restarted.append(1), lambda: None, self.current, self.lock_path)
        self.assertEqual(release.active(self.current)['id'], 'a' * 16)
        second = self.stage('b' * 16)
        release.activate(second, lambda: restarted.append(2), lambda: None, self.current, self.lock_path)
        self.assertEqual(release.active(self.current)['id'], 'b' * 16)
        self.assertEqual(restarted, [1, 2])

    def test_failed_health_check_puts_the_previous_release_back(self):
        first, second = self.stage('a' * 16), self.stage('b' * 16)
        release.activate(first, lambda: None, lambda: None, self.current, self.lock_path)
        restarts = []
        def check():
            raise SystemExit('collector did not come up')
        with self.assertRaises(SystemExit):
            release.activate(second, lambda: restarts.append(release.active(self.current)['id']), check, self.current, self.lock_path)
        self.assertEqual(release.active(self.current)['id'], 'a' * 16)
        self.assertEqual(restarts, ['b' * 16, 'a' * 16])

    def test_failed_first_activation_leaves_no_release_active(self):
        first = self.stage('a' * 16)
        with self.assertRaises(RuntimeError):
            release.activate(first, lambda: None, mock.Mock(side_effect=RuntimeError('down')), self.current, self.lock_path)
        self.assertIsNone(release.active(self.current))

    def test_a_manifest_must_name_its_own_directory(self):
        directory = self.stage('a' * 16)
        (directory / 'release.json').write_text(json.dumps({'id': 'b' * 16, 'image': 'x'}))
        with self.assertRaises(ValueError):
            release.activate(directory, lambda: None, lambda: None, self.current, self.lock_path)

    def test_activation_waits_for_a_create_holding_the_shared_lock(self):
        first, second = self.stage('a' * 16), self.stage('b' * 16)
        release.activate(first, lambda: None, lambda: None, self.current, self.lock_path)
        seen, holding, done = [], threading.Event(), threading.Event()
        def creating():
            with release.lock(shared=True, path=self.lock_path):
                holding.set()
                seen.append(release.active(self.current)['id'])
                time.sleep(0.3)
                seen.append(release.active(self.current)['id'])
        thread = threading.Thread(target=creating)
        thread.start()
        holding.wait()
        release.activate(second, lambda: None, lambda: None, self.current, self.lock_path)
        thread.join()
        self.assertEqual(seen, ['a' * 16, 'a' * 16])
        self.assertEqual(release.active(self.current)['id'], 'b' * 16)


class CreateTests(unittest.TestCase):
    def setUp(self):
        for name in ('validate_archive', 'preflight', 'import_archive', 'remember'):
            patch = mock.patch.object(mechanics, name)
            patch.start()
            self.addCleanup(patch.stop)
        self.made = mock.patch.object(mechanics, 'create_container', return_value='cid').start()
        self.addCleanup(mock.patch.stopall)
        self.archive = f'/tmp/{SID}.tar.gz'

    def test_without_a_release_the_default_image_is_used(self):
        self.assertEqual(mechanics.create(SID, self.archive), 'cid')
        self.assertEqual(self.made.call_args.args[:2], (SID, ["--label", mechanics.LABEL + "=" + SID]))  # image: image()

    def test_a_different_active_release_refuses_the_create(self):
        with mock.patch.object(release, 'lock'), mock.patch.object(release, 'active', return_value={'id': 'b' * 16, 'image': 'i'}):
            with self.assertRaises(SystemExit) as raised:
                mechanics.create(SID, self.archive, expect_release='a' * 16)
        self.assertIn('b' * 16, str(raised.exception))
        self.made.assert_not_called()

    def test_the_expected_release_creates_from_its_image_and_labels_it(self):
        with mock.patch.object(release, 'lock') as lock, \
                mock.patch.object(release, 'active', return_value={'id': 'a' * 16, 'image': 'raytrace-sandbox:x'}):
            mechanics.create(SID, self.archive, mechanics.Limits(cpus='1'), expect_release='a' * 16)
        lock.assert_called_once_with(shared=True)
        name, labels, limits, image_name = self.made.call_args.args
        self.assertIn(release.LABEL + '=' + 'a' * 16, labels)
        self.assertEqual((limits.cpus, image_name), ('1', 'raytrace-sandbox:x'))

    def test_only_a_staged_archive_is_read(self):
        with self.assertRaises(ValueError):
            mechanics.create(SID, '/etc/passwd')


class CommandLineTests(unittest.TestCase):
    def test_a_host_layer_adds_actions(self):
        state = {'Id': 'c' * 64, 'State': {'Running': True}}
        called = []
        with mock.patch.object(mechanics, 'inspect', return_value=state):
            mechanics.main({'stats': lambda opts, s: called.append(('stats', s)),
                            'ping': lambda opts, s: called.append(('ping', opts.id, s))}, argv=['stats'])
            mechanics.main({'ping': lambda opts, s: called.append(('ping', opts.id, s))}, argv=['ping', SID])
        self.assertEqual(called, [('stats', None), ('ping', SID, state)])

    def test_unknown_actions_are_refused(self):
        with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
            mechanics.main(argv=['no-such-action', SID])

    def test_legacy_fork_actions_are_removed(self):
        for legacy in ('fork-create', 'fork-run', 'fork-check', 'fork-collect', 'fork-stop', 'fork-delete'):
            self.assertNotIn(legacy, mechanics.ACTIONS)
            with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
                mechanics.main(argv=[legacy, FORK])

    def test_branch_auth_policy_governs_auth_and_sandbox_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_home = root / 'p-home'
            c_home = root / 'c-home'
            p_ws = root / 'p-ws'
            c_ws = root / 'c-ws'
            for d in (p_home, c_home, p_ws, c_ws):
                d.mkdir()
            (p_home / '.claude').mkdir()
            (p_home / '.claude' / '.credentials.json').write_text('{"tok":"ok"}')
            (p_home / '.raytace').mkdir()
            (p_home / '.raytace' / 'sandbox-token').write_text('a' * 48)
            (p_home / '.ssh').mkdir()
            (p_home / '.ssh' / 'id_rsa').write_text('PRIVATE')
            (p_home / '.npmrc').write_text('//registry/:_authToken=secret')

            mounts = {
                f'{SID}-workspace': str(p_ws),
                f'{SID}-home': str(p_home),
                f'{FORK}-workspace': str(c_ws),
                f'{FORK}-home': str(c_home),
            }
            req = {
                'parent': SID,
                'workspace_mode': 'snapshot',
                'commit': 'c' * 40,
                'session': '12345678-1234-1234-1234-123456789012',
                'transcript': '',
                'hook': 'console.log(1)',
                'auth_mode': 'owner_session',
                'copy_sandbox_token': True,
            }

            def run_branch(request, policy):
                for p in list(c_home.iterdir()):
                    if p.is_dir():
                        import shutil
                        shutil.rmtree(p)
                    else:
                        p.unlink()
                with mock.patch('sys.stdin') as stdin, \
                        mock.patch.object(mechanics, 'inspect', return_value={'Config': {'Image': 'img'}, 'State': {'Running': False}}), \
                        mock.patch.object(mechanics, 'preflight'), \
                        mock.patch.object(mechanics, 'create_container', return_value='cid') as mk, \
                        mock.patch.object(mechanics, '_volume_mount_optional', side_effect=lambda name: mounts.get(name)), \
                        mock.patch.object(mechanics, 'run'), \
                        mock.patch.object(mechanics, 'remember'), \
                        mock.patch.object(mechanics, 'start_container'), \
                        mock.patch.object(mechanics, 'enable_claude'), \
                        mock.patch.object(mechanics, 'as_node', return_value=b''), \
                        mock.patch.object(mechanics, 'GUARDRAILS', root / 'guardrails'), \
                        mock.patch('builtins.print'):
                    stdin.buffer.read.return_value = json.dumps(request).encode()
                    mechanics.main(branch_auth_policy=policy, argv=['branch', FORK])
                    labels = mk.call_args.args[1]
                    self.assertIn(f'{mechanics.FORK_OF}={SID}', labels)
                return {
                    'auth': (c_home / '.claude' / '.credentials.json').exists(),
                    'token': (c_home / '.raytace' / 'sandbox-token').exists(),
                    'ssh': (c_home / '.ssh' / 'id_rsa').exists(),
                    'npmrc': (c_home / '.npmrc').exists(),
                }

            # Local default (policy=None): honors request; never copies .ssh or .npmrc.
            res = run_branch(req, None)
            self.assertEqual(res, {'auth': True, 'token': True, 'ssh': False, 'npmrc': False})

            # Separate opt-in: auth_mode=owner_session without copy_sandbox_token does NOT copy token.
            res = run_branch({**req, 'copy_sandbox_token': False}, None)
            self.assertEqual(res, {'auth': True, 'token': False, 'ssh': False, 'npmrc': False})

            # Strict cloud policy returning False strips both auth and token.
            res = run_branch(req, lambda _data: False)
            self.assertEqual(res, {'auth': False, 'token': False, 'ssh': False, 'npmrc': False})

            # Cloud policy returning dict can allow token attribution without auth (or vice versa).
            res = run_branch(req, lambda _data: {'auth_mode': 'fresh', 'copy_sandbox_token': True})
            self.assertEqual(res, {'auth': False, 'token': True, 'ssh': False, 'npmrc': False})

    def test_copy_home_allowlist_refuses_symlinks_escaping_dirs_and_fifos(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_home = root / 'p-home'
            c_home = root / 'c-home'
            outside = root / 'outside'
            for d in (p_home, c_home, outside):
                d.mkdir()
            host_secret = outside / 'host-secret'
            host_secret.write_text('TOP_SECRET_HOST_TOKEN')
            (outside / '.credentials.json').write_text('OUTSIDE_CREDS')

            # Leaf symlink, directory symlink, and FIFO must all be skipped safely.
            os.symlink(host_secret, p_home / '.claude.json')
            os.symlink(outside, p_home / '.claude')
            (p_home / '.raytace').mkdir()
            os.mkfifo(p_home / '.raytace' / 'sandbox-token')

            # Valid regular file must be copied with its mode preserved.
            (p_home / '.raytace-codex').mkdir(mode=0o700)
            cfg = p_home / '.raytace-codex' / 'config.toml'
            cfg.write_text('model = "safe"\n')
            os.chmod(cfg, 0o600)

            copied = mechanics._copy_home_allowlist(
                str(p_home),
                str(c_home),
                ['.claude.json', '.claude/.credentials.json', '.raytace/sandbox-token',
                 '../outside/host-secret', '/etc/passwd', '.raytace-codex/config.toml'],
            )
            self.assertEqual(copied, ['.raytace-codex/config.toml'])
            self.assertFalse((c_home / '.claude.json').exists())
            self.assertFalse((c_home / '.claude').exists())
            self.assertFalse((c_home / '.raytace' / 'sandbox-token').exists())
            self.assertEqual((c_home / '.raytace-codex' / 'config.toml').read_text(), 'model = "safe"\n')
            self.assertEqual(os.stat(c_home / '.raytace-codex' / 'config.toml').st_mode & 0o777, 0o600)

    def test_copy_home_allowlist_immune_to_toctou_symlink_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p_home = root / 'p-home'
            c_home = root / 'c-home'
            p_home.mkdir()
            c_home.mkdir()
            host_secret = root / 'host-secret'
            host_secret.write_text('TOP_SECRET_HOST_TOKEN')
            cred_dir = p_home / '.claude'
            cred_dir.mkdir()
            cred_file = cred_dir / '.credentials.json'
            cred_file.write_text('{"tok":"safe"}')

            real_fstat = os.fstat
            swapped = {'done': False}

            def swap_on_file_fstat(fd):
                st = real_fstat(fd)
                if not swapped['done'] and (st.st_mode & 0o170000) == 0o100000:
                    swapped['done'] = True
                    cred_file.unlink()
                    os.symlink(host_secret, cred_file)
                return st

            with mock.patch.object(mechanics.os, 'fstat', side_effect=swap_on_file_fstat):
                copied = mechanics._copy_home_allowlist(str(p_home), str(c_home), ['.claude/.credentials.json'])
            self.assertTrue(swapped['done'])
            self.assertEqual(copied, ['.claude/.credentials.json'])
            self.assertEqual((c_home / '.claude' / '.credentials.json').read_text(), '{"tok":"safe"}')

    def test_branch_pauses_running_parent_during_home_allowlist_copy_for_all_modes(self):
        for mode in ('live', 'empty'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                p_ws, c_ws = root / 'p-ws', root / 'c-ws'
                p_home, c_home = root / 'p-home', root / 'c-home'
                for d in (p_ws, c_ws, p_home, c_home):
                    d.mkdir()
                (p_home / '.claude.json').write_text('{"ok":true}')
                mounts = {
                    f'{SID}-workspace': str(p_ws),
                    f'{FORK}-workspace': str(c_ws),
                    f'{SID}-home': str(p_home),
                    f'{FORK}-home': str(c_home),
                }
                events = []

                def fake_run(*args, **kwargs):
                    if args[:2] == ('docker', 'pause'):
                        events.append('pause')

                def fake_subproc_run(cmd, **kwargs):
                    if cmd[:2] == ['docker', 'unpause']:
                        events.append('unpause')
                    return mock.Mock(returncode=0, stdout='', stderr='')

                real_copy = mechanics._copy_home_allowlist

                def track_copy(*args, **kwargs):
                    events.append('copy_home')
                    return real_copy(*args, **kwargs)

                with mock.patch.object(mechanics, 'inspect', return_value={'Config': {'Image': 'img'}, 'State': {'Running': True}}), \
                        mock.patch.object(mechanics, 'preflight'), \
                        mock.patch.object(mechanics, 'create_container', return_value='cid'), \
                        mock.patch.object(mechanics, '_volume_mount_optional', side_effect=mounts.get), \
                        mock.patch.object(mechanics, 'run', side_effect=fake_run), \
                        mock.patch.object(mechanics.subprocess, 'run', side_effect=fake_subproc_run), \
                        mock.patch.object(mechanics, 'sync_delta_dir', side_effect=lambda *a: events.append('sync_delta')), \
                        mock.patch.object(mechanics, '_copy_home_allowlist', side_effect=track_copy), \
                        mock.patch.object(mechanics, 'remember'), \
                        mock.patch.object(mechanics, 'GUARDRAILS', root / 'guardrails'):
                    mechanics.branch(SID, FORK, workspace_mode=mode, inherit_env=False, auth_mode='owner_session', start_child=False)

                self.assertEqual(events.count('pause'), 1, mode)
                self.assertEqual(events.count('unpause'), 1, mode)
                self.assertLess(events.index('pause'), events.index('copy_home'), mode)
                self.assertLess(events.index('copy_home'), events.index('unpause'), mode)
                self.assertEqual((c_home / '.claude.json').read_text(), '{"ok":true}', mode)

    def test_branch_interactive_child_uses_parent_label_and_inherits_guardrails(self):
        child = 'rtp-' + 'c' * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gdir = root / 'guardrails'
            gdir.mkdir()
            (gdir / f'{SID}.json').write_text(json.dumps({
                'restricted': ['secrets.txt'], 'watched': ['README.md'], 'blocked': ['curl'],
            }))
            applied = []
            with mock.patch.object(mechanics, 'inspect', return_value={'Config': {'Image': 'img'}, 'State': {'Running': False}}), \
                    mock.patch.object(mechanics, 'preflight'), \
                    mock.patch.object(mechanics, 'create_container', return_value='cid') as mk, \
                    mock.patch.object(mechanics, '_volume_mount_optional', return_value=None), \
                    mock.patch.object(mechanics, 'remember'), \
                    mock.patch.object(mechanics, 'GUARDRAILS', gdir), \
                    mock.patch.object(mechanics, 'guardrails', side_effect=lambda sid, st, restricted=None, watched=None, blocked=None, **kw: applied.append((sid, restricted, watched, blocked))):
                out = mechanics.branch(SID, child, workspace_mode='live', inherit_env=False)
            self.assertEqual(out['container_id'], 'cid')
            labels = mk.call_args.args[1]
            self.assertIn(f'{mechanics.PARENT}={SID}', labels)
            self.assertFalse(any(l.startswith(mechanics.FORK_OF + '=') for l in labels))
            self.assertEqual(applied, [(child, ['secrets.txt'], ['README.md'], ['curl'])])

    def test_branch_snapshot_applies_overrides_before_guardrails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gdir = root / 'guardrails'
            gdir.mkdir()
            (gdir / f'{SID}.json').write_text(json.dumps({
                'restricted': ['app.py'], 'watched': [], 'blocked': ['rm'],
            }))
            order = []
            def fake_as_node(container, *command, data=None, check=True):
                if any('app.py' in str(arg) for arg in command):
                    order.append('file_override')
                return b''
            def fake_guardrails(sid, st, restricted=None, watched=None, blocked=None, **kw):
                order.append(('guardrails', restricted, blocked))
                return {}
            with mock.patch.object(mechanics, 'inspect', return_value={'Config': {'Image': 'img'}, 'State': {'Running': False}}), \
                    mock.patch.object(mechanics, 'preflight'), \
                    mock.patch.object(mechanics, 'create_container', return_value='cid'), \
                    mock.patch.object(mechanics, '_volume_mount_optional', return_value=None), \
                    mock.patch.object(mechanics, 'run'), \
                    mock.patch.object(mechanics, 'start', side_effect=lambda sid: order.append('start')), \
                    mock.patch.object(mechanics, 'remember'), \
                    mock.patch.object(mechanics, 'start_container'), \
                    mock.patch.object(mechanics, 'enable_claude', side_effect=lambda sid, h: order.append('hook')), \
                    mock.patch.object(mechanics, 'as_node', side_effect=fake_as_node), \
                    mock.patch.object(mechanics, 'GUARDRAILS', gdir), \
                    mock.patch.object(mechanics, 'guardrails', side_effect=fake_guardrails):
                mechanics.branch(
                    SID, FORK, workspace_mode='snapshot', commit='c' * 40,
                    files={'app.py': 'patched'}, hook='// hook',
                )
            self.assertEqual(order.index('file_override'), 0)
            self.assertGreater(order.index(('guardrails', ['app.py'], ['rm'])), order.index('file_override'))

    def test_branch_inherits_deny_outside_workspace_alone(self):
        child = 'rtp-' + 'c' * 32
        with tempfile.TemporaryDirectory() as tmp:
            gdir = Path(tmp) / 'guardrails'
            gdir.mkdir()
            (gdir / f'{SID}.json').write_text(json.dumps({
                'restricted': [], 'watched': [], 'blocked': [],
                'denied': [], 'deniedOperations': [], 'lockFiles': [],
                'allowed': [], 'denyOutsideWorkspace': True,
            }))
            applied = []
            with mock.patch.object(mechanics, 'inspect', return_value={'Config': {'Image': 'img'}, 'State': {'Running': False}}), \
                    mock.patch.object(mechanics, 'preflight'), \
                    mock.patch.object(mechanics, 'create_container', return_value='cid'), \
                    mock.patch.object(mechanics, '_volume_mount_optional', return_value=None), \
                    mock.patch.object(mechanics, 'remember'), \
                    mock.patch.object(mechanics, 'GUARDRAILS', gdir), \
                    mock.patch.object(mechanics, 'guardrails',
                                      side_effect=lambda sid, st, **kw: applied.append((sid, kw))):
                mechanics.branch(SID, child, workspace_mode='live', inherit_env=False)
            self.assertEqual(len(applied), 1)
            self.assertIs(applied[0][1].get('deny_outside_workspace'), True)

    def test_branch_stops_to_lock_policy_denies_when_restricted_is_empty(self):
        child = 'rtp-' + 'c' * 32
        with tempfile.TemporaryDirectory() as tmp:
            gdir = Path(tmp) / 'guardrails'
            gdir.mkdir()
            (gdir / f'{SID}.json').write_text(json.dumps({
                'restricted': [], 'watched': [], 'blocked': [],
                'denied': ['secrets'], 'deniedOperations': [],
                'lockFiles': ['secrets/a.txt'], 'allowed': [],
                'denyOutsideWorkspace': False,
            }))
            applied = []
            with mock.patch.object(mechanics, 'inspect', return_value={'Config': {'Image': 'img'}, 'State': {'Running': False}}), \
                    mock.patch.object(mechanics, 'preflight'), \
                    mock.patch.object(mechanics, 'create_container', return_value='cid'), \
                    mock.patch.object(mechanics, '_volume_mount_optional', return_value=None), \
                    mock.patch.object(mechanics, 'remember'), \
                    mock.patch.object(mechanics, 'as_node', return_value=b''), \
                    mock.patch.object(mechanics, 'start'), \
                    mock.patch.object(mechanics, 'run') as run, \
                    mock.patch.object(mechanics, 'GUARDRAILS', gdir), \
                    mock.patch.object(mechanics, 'guardrails',
                                      side_effect=lambda sid, st, **kw: applied.append((sid, kw))):
                mechanics.branch(SID, child, workspace_mode='live', inherit_env=False,
                                 files={'app.py': 'x'})
            self.assertIn(('docker', 'stop', '-t', '3', child), [call.args for call in run.call_args_list])
            self.assertEqual(applied[0][1].get('lock_files'), ['secrets/a.txt'])
            self.assertEqual(applied[0][1].get('denied'), ['secrets'])

    def test_exec_stream_and_capture_modes_and_validation(self):
        with mock.patch.object(mechanics, 'inspect', return_value={'Id': 'c' * 64, 'State': {'Running': True}}):
            with mock.patch('subprocess.call', return_value=7) as call_mock:
                rc = mechanics.exec_in_sandbox(FORK, {'argv': ['claude', '-p', 'hi'], 'mode': 'stream', 'timeout_seconds': 30})
            self.assertEqual(rc, 7)
            cmd = call_mock.call_args.args[0]
            self.assertIn('timeout', cmd)
            self.assertEqual(cmd[-3:], ['claude', '-p', 'hi'])

            with mock.patch('subprocess.run', return_value=mock.Mock(returncode=1, stdout=b'failed test\n')):
                out = mechanics.exec_in_sandbox(SID, {'argv': ['sh', '-c', 'npm test'], 'mode': 'capture', 'max_output_bytes': 100})
            self.assertEqual(out, {'exit_code': 1, 'timed_out': False, 'output': 'failed test\n'})

            with mock.patch('subprocess.run', return_value=mock.Mock(returncode=124, stdout=b'hung')):
                out = mechanics.exec_in_sandbox(FORK, {'argv': ['sleep', '999'], 'mode': 'capture', 'timeout_seconds': 1})
            self.assertTrue(out['timed_out'])

            for bad in ({'argv': []}, {'argv': ['echo'], 'cwd': '/etc'}, {'argv': ['echo'], 'cwd': '/workspace/../etc'},
                        {'argv': ['echo'], 'timeout_seconds': 0}, {'argv': ['echo'], 'timeout_seconds': 9999},
                        {'argv': ['echo'], 'mode': 'bogus'}):
                with self.assertRaises(ValueError):
                    mechanics.exec_in_sandbox(SID, bad)

    def test_collect_snapshots_verifies_parent_label_for_both_id_types(self):
        child = 'rtp-' + 'd' * 32
        state = {'Config': {'Labels': {mechanics.PARENT: SID}}, 'State': {'Running': True}}
        with mock.patch.object(mechanics, 'inspect', return_value=state), \
                mock.patch.object(mechanics, 'start_container'), \
                mock.patch.object(mechanics, 'as_node', return_value=b''):
            self.assertEqual(mechanics.collect_snapshots(child, 'a' * 40, parent_sid=SID), {'final': None, 'changes': []})
            with self.assertRaises(ValueError):
                mechanics.collect_snapshots(child, 'a' * 40, parent_sid='rtp-' + '9' * 32)

    def test_stop_and_delete_accept_both_rtp_and_rtf_via_cli(self):
        stopped = []
        deleted = []
        with mock.patch.object(mechanics, 'inspect', return_value={'Id': 'c' * 64, 'State': {'Running': False}}), \
                mock.patch.object(mechanics, 'stop', side_effect=stopped.append), \
                mock.patch.object(mechanics, 'delete', side_effect=lambda sid, forget=False: deleted.append((sid, forget))):
            mechanics.main(argv=['stop', FORK])
            mechanics.main(argv=['delete', FORK, '--confirm', FORK, '--forget-evidence'])
        self.assertEqual(stopped, [FORK])
        self.assertEqual(deleted, [(FORK, True)])

    def test_delete_runs_registered_cleanups(self):
        cleaned = []
        mechanics.register_delete_cleanup(cleaned.append)
        self.addCleanup(mechanics.DELETE_CLEANUP.clear)
        with mock.patch.object(mechanics, 'inspect', return_value={'Id': 'c' * 64, 'State': {'Running': False}}), \
                mock.patch.object(mechanics, 'run'), mock.patch.object(mechanics, 'CONTAINERS', Path('/nonexistent')), \
                mock.patch.object(mechanics, 'HOOKS', Path('/nonexistent')), mock.patch.object(mechanics, 'GUARDRAILS', Path('/nonexistent')), \
                mock.patch('subprocess.run', return_value=mock.Mock(returncode=1)):
            mechanics.delete(SID)
        self.assertEqual(cleaned, [SID])

    def test_set_guardrails_accepts_the_file_policy_lists(self):
        state = {'State': {'Running': True}}
        with mock.patch.object(mechanics, 'guardrails', return_value={}) as applied:
            mechanics.set_guardrails(SID, state, {
                'restricted': ['notes.md'],
                'denied': ['secrets', '/home/node/.ssh'],
                'allowed': ['/home/node/.ssh/known_hosts'],
                'deniedOperations': [{'path': 'config/prod.json', 'operations': ['read']}],
                'lockFiles': ['secrets/a.txt'],
                'denyOutsideWorkspace': True,
            })
        args = applied.call_args.args
        self.assertEqual(args[2], ['notes.md'])
        self.assertEqual(args[5], ['secrets', '/home/node/.ssh'])
        self.assertEqual(args[6], ['/home/node/.ssh/known_hosts'])
        self.assertEqual(args[7], [{'path': 'config/prod.json', 'operations': ['read']}])
        self.assertIs(args[8], True)
        self.assertEqual(args[9], ['secrets/a.txt'])

    def test_set_guardrails_refuses_paths_outside_the_sandbox(self):
        for denied in (['/etc/passwd'], ['../outside'], ['/home/node/../etc']):
            with self.assertRaises(ValueError):
                mechanics.set_guardrails(SID, {'State': {'Running': True}}, {'restricted': [], 'denied': denied})
        with self.assertRaises(ValueError):
            mechanics.set_guardrails(SID, {'State': {'Running': True}}, {
                'restricted': [], 'deniedOperations': [{'path': 'a', 'operations': ['chmod']}],
            })
        with self.assertRaises(ValueError):
            mechanics.set_guardrails(SID, {'State': {'Running': True}}, {
                'restricted': [], 'lockFiles': ['/etc/passwd'],
            })

    def test_guardrails_stores_and_writes_the_policy_lists(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(mechanics, 'GUARDRAILS', Path(tmp)), \
                mock.patch('subprocess.check_output', return_value=tmp), \
                mock.patch.object(mechanics, 'lock', return_value=False) as lock, \
                mock.patch.object(mechanics, 'write_as_root') as written, \
                mock.patch.object(mechanics, 'present', return_value=True):
            out = mechanics.guardrails(SID, {'State': {'Running': True}},
                                       restricted=['notes.md'], denied=['secrets', '/home/node/.ssh'],
                                       denied_operations=[{'path': 'config/prod.json', 'operations': ['read']}],
                                       allowed=['/home/node/.ssh/known_hosts'], deny_outside_workspace=True)
            kept = json.loads((Path(tmp) / (SID + '.json')).read_text())
        self.assertEqual(kept['denied'], ['secrets', '/home/node/.ssh'])
        self.assertTrue(kept['denyOutsideWorkspace'])
        self.assertEqual(out['denied'], ['secrets', '/home/node/.ssh'])
        # A denied project file is locked like a restricted one; the absolute
        # home path is the hook's to refuse, not a file to lock.
        locked = [call.args[1] for call in lock.call_args_list]
        self.assertIn('secrets', locked)
        self.assertNotIn('/home/node/.ssh', locked)
        written.assert_called_once()

    def test_guardrails_locks_expanded_policy_files_and_unlocks_them(self):
        state = {'State': {'Running': False}}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(mechanics, 'GUARDRAILS', Path(tmp)), \
                mock.patch('subprocess.check_output', return_value=tmp), \
                mock.patch.object(mechanics, 'lock', return_value=True) as lock, \
                mock.patch.object(mechanics, 'write_as_root'), \
                mock.patch.object(mechanics, 'present', return_value=True):
            out = mechanics.guardrails(SID, state, restricted=[], denied=['secrets'],
                                       denied_operations=[], lock_files=['secrets/a.txt'],
                                       allowed=[], deny_outside_workspace=False)
            kept = json.loads((Path(tmp) / (SID + '.json')).read_text())
            self.assertEqual(kept['lockFiles'], ['secrets/a.txt'])
            self.assertEqual(out['lockFiles'], ['secrets/a.txt'])
            applied = [(call.args[1], call.args[2]) for call in lock.call_args_list]
            self.assertIn(('secrets/a.txt', True), applied)

            # Removing the directory rule must unlock the file it expanded to.
            lock.reset_mock()
            mechanics.guardrails(SID, state, restricted=[], denied=[],
                                 denied_operations=[], lock_files=[],
                                 allowed=[], deny_outside_workspace=False)
            removed = [(call.args[1], call.args[2]) for call in lock.call_args_list]
            self.assertIn(('secrets/a.txt', False), removed)

    def test_guardrails_writes_the_hook_list_when_only_outside_deny_is_set(self):
        state = {'State': {'Running': True}}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(mechanics, 'GUARDRAILS', Path(tmp)), \
                mock.patch('subprocess.check_output', return_value=tmp), \
                mock.patch.object(mechanics, 'lock', return_value=False), \
                mock.patch.object(mechanics, 'write_as_root') as written, \
                mock.patch.object(mechanics, 'present', return_value=True):
            mechanics.guardrails(SID, state, restricted=[], denied=[], denied_operations=[],
                                 lock_files=[], allowed=[], deny_outside_workspace=True)
        written.assert_called_once()

    def test_install_claude_hooks_covers_search_and_notebook_read_tools(self):
        written = {}
        with mock.patch('subprocess.run'), \
                mock.patch.object(mechanics, 'write_as_root', side_effect=lambda _c, path, content: written.__setitem__(path, content)):
            mechanics.install_claude_hooks(SID, b'console.log(1)\n')
        settings = json.loads(written['/etc/claude-code/managed-settings.json'].decode())
        matcher = settings['hooks']['PreToolUse'][0]['matcher'].split('|')
        for tool in ('Bash', 'Read', 'NotebookRead', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'Grep', 'Glob', 'LS'):
            self.assertIn(tool, matcher)
        codex_hooks = json.loads(written['/etc/codex/hooks.json'].decode())
        codex_hook = codex_hooks['hooks']['UserPromptSubmit'][0]['hooks'][0]
        self.assertEqual(codex_hook['command'], '/usr/local/bin/node /opt/raytace-codex/hook.mjs')
        self.assertEqual(codex_hook['timeout'], 2)
        self.assertEqual(written['/opt/raytace-codex/hook.mjs'],
                         (Path(__file__).parent / 'codex-hook.mjs').read_bytes())

    def test_read_sandbox_token_rejects_symlinks_fifos_oversized_and_injection(self):
        valid = 'tok_' + 'a1B2c3D4' * 6
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dot = root / '.raytace'
            dot.mkdir()
            token_file = dot / 'sandbox-token'

            real_run = subprocess.run

            def run_script(folder):
                return real_run(
                    [sys.executable, '-I', '-c', mechanics._READ_TOKEN_SCRIPT, str(folder), 'sandbox-token'],
                    capture_output=True, check=False, timeout=2)

            # 1. Valid regular file returns the token.
            token_file.write_text(valid + '\n')
            with mock.patch('subprocess.run', side_effect=lambda *a, **kw: run_script(dot)):
                self.assertEqual(mechanics._read_sandbox_token(SID), valid)

            # 2. Symlink to /dev/zero is rejected via O_NOFOLLOW (0 bytes, no OOM).
            token_file.unlink()
            os.symlink('/dev/zero', token_file)
            with mock.patch('subprocess.run', side_effect=lambda *a, **kw: run_script(dot)):
                self.assertEqual(mechanics._read_sandbox_token(SID), '')

            # 3. Named pipe (FIFO) returns immediately via O_NONBLOCK + S_ISREG (no hang).
            token_file.unlink()
            os.mkfifo(token_file)
            with mock.patch('subprocess.run', side_effect=lambda *a, **kw: run_script(dot)):
                self.assertEqual(mechanics._read_sandbox_token(SID), '')

            # 4. Oversized file is capped to 201 bytes and rejected.
            token_file.unlink()
            token_file.write_bytes(b'a' * 10_000)
            raw = run_script(dot)
            self.assertEqual(len(raw.stdout), 201)
            with mock.patch('subprocess.run', return_value=raw):
                self.assertEqual(mechanics._read_sandbox_token(SID), '')

            # 5. Non-ASCII binary and URL path injection are rejected cleanly.
            for bad in (b'\xff\xfe\x00' * 20, b'../../external/github#' + b'a' * 40):
                token_file.write_bytes(bad)
                with mock.patch('subprocess.run', side_effect=lambda *a, **kw: run_script(dot)):
                    self.assertEqual(mechanics._read_sandbox_token(SID), '')

            # 6. Symlinked parent directory (.raytace) is rejected via O_NOFOLLOW | O_DIRECTORY.
            real_dir = root / 'real'
            real_dir.mkdir()
            (real_dir / 'sandbox-token').write_text(valid)
            link_dir = root / 'link-raytace'
            os.symlink(real_dir, link_dir)
            with mock.patch('subprocess.run', side_effect=lambda *a, **kw: run_script(link_dir)):
                self.assertEqual(mechanics._read_sandbox_token(SID), '')

    def test_install_claude_hooks_validates_token_and_bounds_exec_timeout(self):
        valid = 'tok_' + 'z9Y8x7W6' * 6
        calls = []

        def fake_run(cmd, **kw):
            calls.append((cmd, kw))
            if '/usr/bin/python3' in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=(valid + '\n').encode(), stderr=b'')
            return subprocess.CompletedProcess(cmd, 0, stdout=b'', stderr=b'')

        written = {}
        with mock.patch('subprocess.run', side_effect=fake_run), \
                mock.patch.object(mechanics, 'bridge', return_value='http://127.0.0.1:8799'), \
                mock.patch.object(mechanics, 'write_as_root', side_effect=lambda _c, path, content: written.__setitem__(path, content)):
            mechanics.install_claude_hooks(SID, b'console.log(1)\n')

        token_call = [c for c in calls if '/usr/bin/python3' in c[0]][0]
        self.assertIn('-I', token_call[0])
        self.assertEqual(token_call[1].get('timeout'), 5)
        cfg = json.loads(written['/etc/opencode/opencode.json'].decode())
        self.assertEqual(cfg['providers']['raytace']['settings']['baseURL'], f'http://127.0.0.1:8799/raytace/opencode/{valid}/v1')

        # Timeout returns '' and opencode_config refuses path injection directly.
        with mock.patch('subprocess.run', side_effect=subprocess.TimeoutExpired(['docker'], 5)):
            self.assertEqual(mechanics._read_sandbox_token(SID), '')
        injected = json.loads(mechanics.opencode_config('http://127.0.0.1:8799', '../../external/github#').decode())
        self.assertEqual(injected['providers']['raytace']['settings']['baseURL'], 'http://127.0.0.1:8799/raytace/opencode/v1')


class BridgeFrontTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.files = {'BRIDGE': root / 'bridge', 'BRIDGE_FRONT': root / 'bridge-front', 'BRIDGE_UPSTREAM': root / 'bridge-upstream'}
        for module in (network, engine):
            for name, path in self.files.items():
                if hasattr(module, name):
                    patch = mock.patch.object(module, name, path)
                    patch.start()
                    self.addCleanup(patch.stop)

    def test_without_a_front_sandboxes_reach_the_bridge_directly(self):
        self.assertIsNone(network.write_bridge('10.0.0.5:8799'))
        self.assertEqual(self.files['BRIDGE'].read_text(), 'http://10.0.0.5:8799\n')
        self.assertEqual(engine.bridge_addresses(), {'10.0.0.5:8799'})

    def test_with_a_front_sandboxes_reach_it_and_both_are_raytraces_own(self):
        self.files['BRIDGE_FRONT'].write_text('8790\n')
        self.assertEqual(network.write_bridge('10.0.0.5:8799'), 8790)
        self.assertEqual(self.files['BRIDGE'].read_text(), f'http://{network.GATEWAY}:8790\n')
        self.assertEqual(engine.bridge_addresses(), {f'{network.GATEWAY}:8790', '10.0.0.5:8799'})
        # And the next run of network.py still finds the bridge itself.
        self.assertEqual(network.private_bridge(), '10.0.0.5:8799')

    def test_a_bad_front_port_is_ignored(self):
        for text in ('53', 'abc', '70000'):
            self.files['BRIDGE_FRONT'].write_text(text)
            self.assertIsNone(network.front_port())


class ForwarderUpstreamTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        root = Path(self.folder.name)
        self.upstream, self.vm = root / 'upstream-dns', root / 'resolv.conf'
        for name, path in (('UPSTREAM', self.upstream), ('VM_RESOLV', self.vm), ('RESOLV', root / 'sandbox-resolv.conf')):
            patch = mock.patch.object(network, name, path)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.dict(os.environ, {}, clear=False)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop('RAYTACE_DNS', None)
        self.upstream.write_text(network.LIMA_HOST + '\n')

    def test_under_qemu_lookups_go_to_the_vms_own_lima_resolver(self):
        self.vm.write_text('# systemd-resolved\nnameserver 192.168.5.3\nsearch .\n')
        self.assertEqual(network.forward_to(), '192.168.5.3')
        # The bridge decision still sees the local Lima VM.
        self.assertEqual(network.resolver(), network.LIMA_HOST)

    def test_under_vz_or_without_a_lima_resolver_it_stays_the_lima_host(self):
        self.vm.write_text('nameserver 192.168.5.2\n')
        self.assertEqual(network.forward_to(), network.LIMA_HOST)
        self.vm.write_text('nameserver 10.20.30.40\nnameserver 1.1.1.1\n')
        self.assertEqual(network.forward_to(), network.LIMA_HOST)
        self.vm.unlink()
        self.assertEqual(network.forward_to(), network.LIMA_HOST)

    def test_empty_upstream_falls_through_to_the_lima_host(self):
        self.upstream.write_text('')
        self.assertEqual(network.resolver(), network.LIMA_HOST)

    def test_whitespace_only_upstream_falls_through_to_the_lima_host(self):
        self.upstream.write_text('   \n')
        self.assertEqual(network.resolver(), network.LIMA_HOST)

    def test_missing_upstream_with_foreign_resolv_uses_that_resolver(self):
        self.upstream.unlink()
        (Path(self.folder.name) / 'sandbox-resolv.conf').write_text('nameserver 10.20.30.40\n')
        self.assertEqual(network.resolver(), '10.20.30.40')

    def test_single_token_resolv_falls_through_to_the_lima_host(self):
        self.upstream.unlink()
        (Path(self.folder.name) / 'sandbox-resolv.conf').write_text('nameserver\n')
        self.assertEqual(network.resolver(), network.LIMA_HOST)

    def test_a_chosen_resolver_is_used_as_is(self):
        self.vm.write_text('nameserver 192.168.5.3\n')
        os.environ['RAYTACE_DNS'] = '8.8.8.8'
        self.assertEqual(network.forward_to(), '8.8.8.8')
        os.environ.pop('RAYTACE_DNS')
        self.upstream.write_text('10.128.0.1\n')
        self.assertEqual(network.forward_to(), '10.128.0.1')


class HermesSandboxTests(unittest.TestCase):
    def test_hermes_managed_config_and_shell_lock_down_routing(self):
        self.assertEqual(mechanics.AGENTS['hermes'], ('Hermes Agent', 'hermes chat'))
        cfg = mechanics.hermes_config('http://172.30.60.1:8799', 'tok123').decode()
        self.assertIn('providers:\n  raytrace:\n    name: "RayTrace Proxy"\n    base_url: "http://172.30.60.1:8799/raytace/hermes/tok123/v1"\n    api_mode: chat_completions\n    key_env: "OPENAI_API_KEY"', cfg)
        self.assertIn('provider: "custom:raytrace"', cfg)
        self.assertIn('base_url: "http://172.30.60.1:8799/raytace/hermes/tok123/v1"', cfg)
        for task in ('vision', 'compression', 'title_generation', 'skills_hub', 'video', 'web_extract', 'background_review'):
            self.assertIn(f'  {task}:\n    provider: "main"', cfg)

        written = {}
        with mock.patch.object(mechanics, 'write_home_files'), \
                mock.patch.object(mechanics, 'run'), \
                mock.patch.object(mechanics, 'bridge', return_value='http://172.30.60.1:8799'), \
                mock.patch.object(mechanics, 'write_as_root', side_effect=lambda _s, path, content: written.__setitem__(path, content)):
            mechanics.set_token(SID, 'a' * 48)
        self.assertIn('/etc/hermes/config.yaml', written)
        self.assertIn(f'/raytace/hermes/{"a" * 48}/v1', written['/etc/hermes/config.yaml'].decode())

        calls = []
        with mock.patch.object(mechanics, 'bridge', return_value='http://172.30.60.1:8799'), \
                mock.patch('subprocess.run', side_effect=lambda cmd, **kw: (calls.append(cmd), mock.Mock(returncode=0))[1]):
            rc = mechanics.shell(SID, agent='hermes')
        self.assertEqual(rc, 0)
        cmd = calls[0][-1]
        self.assertIn('HERMES_HOME=/home/node/.raytace-hermes', cmd)
        self.assertIn('cp /etc/hermes/config.yaml /home/node/.raytace-hermes/config.yaml', cmd)
        self.assertIn('hermes chat --provider custom:raytrace;', cmd)
        self.assertIn('-u OPENROUTER_API_KEY', cmd)
        self.assertIn('-u NOUS_API_KEY', cmd)
        self.assertNotIn('OPENAI_API_KEY', cmd)


class StopAgentsTests(unittest.TestCase):
    def test_stop_agents_kills_opencode_and_hermes_as_node_user(self):
        with mock.patch('subprocess.run') as run:
            mechanics._stop_agents(SID)
        args = run.call_args[0][0]
        self.assertEqual(args[:5], ['docker', 'exec', '-u', '1000', SID])
        self.assertIn('opencode.exe', args[-1])
        self.assertIn('hermes', args[-1])
        self.assertIn('SIGTERM', args[-1])
        self.assertIn('monotonic() + 2', args[-1])
        self.assertIn('!= "Z"', args[-1])

    def test_set_token_stops_agents_after_writing_configs(self):
        calls = []
        with mock.patch.object(mechanics, 'write_home_files'), \
                mock.patch.object(mechanics, 'run'), \
                mock.patch.object(mechanics, 'bridge', return_value='http://172.30.60.1:8799'), \
                mock.patch.object(mechanics, 'write_as_root'), \
                mock.patch('subprocess.run', side_effect=lambda cmd, **kw: calls.append(cmd)):
            mechanics.set_token(SID, 'a' * 48)
        self.assertTrue(any('-u' in cmd and '1000' in cmd and any('opencode' in str(part) for part in cmd) for cmd in calls))


if __name__ == '__main__':
    unittest.main()
