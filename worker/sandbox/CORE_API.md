# Sandbox core API

`worker/sandbox/` is the sandbox core: everything that runs on a sandbox host to
run gVisor sandboxes and record them. The local adapter (`projects.py`, driven by
`raytrace sandbox ... --local` in a Lima VM) is one user. Other host layers can
import it as a library and add their own actions.

The core **applies** what it is given: limits, an image, hooks, files. It never
**decides** them. It knows nothing about accounts, plans, quotas or how a host is
reached.

## Versions

| Constant | Where | Covers |
|---|---|---|
| `CORE_API` | `core/__init__.py` | The functions below: arguments, results, errors and side effects. |
| `EVIDENCE_SCHEMA` | `core/__init__.py` | What the recorder hands on: collector events, the fact engine's facts, `syscall_catalog.sql`. |
| `version()` | `core/__init__.py` | The package version: from `package.json`, or the `VERSION` file that `setup.py` writes beside an installed copy. |

Raise a constant when a consumer would notice the change. The two are separate:
compatible evidence does not mean compatible functions, and the reverse is also
true. **v1 is the behaviour as of this file's introduction, written down.**

## `core.mechanics` (`CORE_API` 2)

Sandbox ids are `rtp-<32 hex>` (project or interactive child sandbox) and
`rtf-<32 hex>` (Playground replay). Core actions `branch`, `exec`, `stop`,
`delete`, and `collect-snapshots` accept both `rtp-*` and `rtf-*` IDs.
Unless noted, a function raises `ValueError` on bad input and
`subprocess.CalledProcessError` when Docker fails.

### Configuration
- `Limits(cpus='2', memory='2g', pids=256, tmp='512m')`: what a sandbox may use.
  It validates strictly; `.args()` gives the `docker create` flags.
  `DEFAULT_LIMITS` holds today's values.
- `image()`: the image used when the caller names none. In order:
  1. the active release's `image`;
  2. `/etc/raytace/image`;
  3. `raytace-gvisor-agent`.
- `bridge()`: the bridge URL sandboxes are given, as `RAYTRACE_BROKER`.
- `container_args(name, labels, limits=None, image_name=None, env_volume=False)`: the one container
  configuration used for projects and forks. It sets:
  - the `raytace-gvisor` runtime and the `raytace-egress` network;
  - no capabilities, `no-new-privileges`, and user 1000;
  - the workspace and home volumes (plus `<name>-env` at `/opt/env` when `env_volume=True`) and the host resolver;
  - the session environment.
- `seed_volume(volume_name, source_dir)`: populates a Docker volume from a host directory using `cp -a --reflink=auto`.
- `create_container(name, labels, limits=None, image_name=None, env_volume=False, seed_env_dir=None)`: makes the
  volumes (seeding `<name>-env` when `seed_env_dir` is given) and the container, without starting it. Returns the container id.

### Lifecycle
- `preflight()`: the collector and resolver must be running, otherwise
  `SystemExit`. It then runs `network.py`.
- `create(sid, archive=None, limits=None, expect_release=None, env_volume=False, seed_env_dir=None)`: creates a project
  sandbox, optionally importing a staged `/tmp/<sid>.tar.gz` and/or seeding `/opt/env`, and returns its container id.
  - With `expect_release`, it holds `core.release.lock(shared=True)` from the
    check until the container exists.
  - It raises `SystemExit` if the active release is a different one, before
    creating anything.
  - The container is made from the release's image and labelled
    `io.raytace.release=<id>`.
- `stage_archive(sid)`: writes the archive from stdin to `/tmp/<sid>.tar.gz`
  (up to 300 MiB).
- `validate_archive(path)`: accepts only regular files with relative paths,
  256 MiB in total.
- `start(sid)`: starts the sandbox so it is recorded, and is safe on a running
  sandbox. In order:
  1. `preflight()`.
  2. If the sandbox started before the collector did, restart it.
  3. Lock its restricted files while it is stopped.
  4. Put back its hook and lists from the host's copies.
  5. Call `remember()`.
- `shell(sid, agent=None, env_file=None)`: an interactive bash in a started sandbox,
  optionally starting `claude` or `codex` first and/or passing a host `--env-file`
  to `docker exec` for this session only. Returns its exit code.
- `stop(sid)`.
- `delete(sid, forget_evidence=False)`: the sandbox must be stopped. Removes:
  - the container;
  - its two volumes, but only ones labelled as its own;
  - the host's copies of its hook and guardrails;
  - with `forget_evidence`, the collector's records of it.

  It then calls every function registered with `register_delete_cleanup(fn)`,
  as `fn(sid)`.
- `listing()`: every managed container, as
  `{id, container_id, status, created, persistent_volumes, has_env, size_bytes, fork_of, parent, release, image}`.
- `remember(name)`: tells the fact engine which container is which sandbox.
- `predates_collector(state)`.

### Inside the sandbox
- `install_claude_hooks(container, hook)`: installs, owned by root, Claude Code hooks and the Codex prompt hook:
  - the hook script;
  - Claude Code's managed settings;
  - Codex's managed config.
- `enable_claude(sid, hook)`: does the same, and keeps the host's copy that
  `start()` puts back.
- `set_token(sid, token)`: writes `~/.raytace/sandbox-token`, the credential the
  hook (`claude-hook.mjs`) sends transcripts with.
- `write_home_files(sid, [(folder, name, bytes)])`: writes files into
  `/home/node/<folder>/<name>`, owned by the agent user (folders 0700, files 0600).
- `write_as_root(container, path, bytes)`, `as_node(container, *command, data=None, check=True)`.

### Branching, execution, guardrails, snapshots, evidence
- `branch(parent_sid, child_sid, *, limits=None, expect_release=None, workspace_mode='live', inherit_env=True, auth_mode='fresh', copy_sandbox_token=False, commit=None, session=None, transcript=None, files=None, delete=None, hook=None, guardrails_data=None, start_child=None)`:
  unified child sandbox creation for both interactive children (`rtp-*`, labelled `io.raytace.parent=<parent>`)
  and Playground replays (`rtf-*`, labelled `io.raytace.fork-of=<parent>`).
  - `workspace_mode`: `'live'` (two-pass reflink clone), `'snapshot'` (`git archive` of `commit`), or `'empty'`.
  - `inherit_env`: reflink clones `<parent>-env` when present.
  - `auth_mode`: `'fresh'` (empty `/home/node`) or `'owner_session'` (copies only `AUTH_ALLOWLIST`:
    `.claude/.credentials.json`, `.claude.json`, `.claude/settings.json`, `.raytace-codex/config.toml`).
  - `copy_sandbox_token`: separate internal opt-in copying `.raytace/sandbox-token` for Playground attribution (never part of `AUTH_ALLOWLIST`).
  - Carries over parent guardrails (`restricted`, `watched`, `blocked`) whenever `workspace_mode != 'empty'`,
    applied after host-supplied `files`/`delete` overrides.
  - Returns `{container_id, parent_id, child_id, has_env, auth_files, pause_ms}`.
- `exec_in_sandbox(sid, request, env_file=None)`: generic bounded execution inside `rtp-*` or `rtf-*`
  as uid `1000` under `timeout -k 5 <timeout_seconds>` (stdin closed).
  - Request: `{argv, cwd='/workspace', timeout_seconds=600, mode='stream'|'capture', max_output_bytes=20000}`.
  - `mode='stream'` streams stdout and returns the container exit code; `mode='capture'` returns `{exit_code, timed_out, output}`.
- `collect_snapshots(child_sid, original, parent_sid=None)`: verifies the child's
  `io.raytace.fork-of` (or `io.raytace.parent`) label matches `parent_sid` (when given),
  bundles its `snapshots.git` into the parent under `refs/forks/<child-id>/*`, and returns `{final, changes}`.
- `guardrails(sid, state, restricted=None, watched=None, blocked=None)` and
  `set_guardrails(sid, state, request)`: restricted, watched and blocked lists.
  Returns `{hook, read_only, restricted, watched, missing}`.
- `snapshot_read(project)` and `read_snapshot(project, running)`.
- `evidence(container, forget=False)` and
  `activity(container, since_ms=0, until_ms=0)`.

### Command line
`main(extra_actions=None, branch_auth_policy=None, argv=None)` is
`projects.py <action> [id] [--archive] [--confirm] [--release] [--since] [--until] [--forget-evidence] [--agent]`.

- `extra_actions` maps a name to `fn(opts, state)`. `state` is the sandbox's
  `docker inspect`, or `None` when the action has no id.
- `branch_auth_policy` is an optional callback `fn(request_dict)` governing
  `auth_mode` and `copy_sandbox_token` for the `branch` CLI action.
- Legacy `fork-create`, `fork-run`, `fork-check`, `fork-collect`, `fork-stop`,
  and `fork-delete` actions are removed in `CORE_API = 2`; replaced by `branch`,
  `exec`, `collect-snapshots`, `stop`, and `delete`.
- `version` prints `{core, core_api, evidence_schema, release, image}`, read from
  what is installed.

## `core.release` (`CORE_API` 1)

A release is the directory `/opt/raytace/releases/<id>/` holding an immutable
`release.json`, with at least `{"id": <id>, "image": <tag>}`. The symlink
`/opt/raytace/current` is the only record of which release is active. A host
without it, such as a local VM, has no releases.

- `lock(shared=False)`: an `flock` on `/run/raytace/release.lock`.
- `active()`: the active release's manifest, or `None`.
- `point(target)`: switches the symlink in one rename, and returns the release
  that was active before.
- `activate(target, restart, check)`: holds the exclusive lock, switches, then
  runs `restart()` and `check()`.
  - If either fails, it switches back, runs `restart()` again and re-raises the
    error.
  - If there was no previous release, it removes the symlink instead.

## Host setup (`setup.py`)

The steps run in this order, and each can run on its own:
`install → network → services → image → activate`. Pass `--root` for where the
core runs from: `/opt/raytace` locally, `/opt/raytace/current` behind releases.

`image` builds with exact `CLAUDE_CODE_VERSION` and `CODEX_VERSION`. These are
either given, or the tested ones in `agents.json`. It then checks
`claude --version` and `codex --version` in the image.

`activate` restarts the services in this order: resolver, collector, viewer.
It then checks:
- the collector's socket exists;
- the resolver answers on the gateway.

## Files the core owns on a host

- **The core writes:**
  - `/etc/raytace/gvisor.json`, `resolv.conf`, `upstream-dns`, `bridge`,
    `bridge-upstream`, `image` and `viewer-token`;
  - the `raytace-collector`, `raytace-viewer` and `raytace-dns` units;
  - `/var/lib/raytace/*`;
  - `--root`.
- **The core only reads** `/etc/raytace/bridge-front`. It holds the port of a
  front before the bridge on the gateway, written by a host layer that runs
  one. Sandboxes are then pointed at the front, and both addresses count as
  RayTrace's own.
- **Anything else under `/etc/raytace/`** belongs to the layer that wrote it.
  The core never overwrites it.
