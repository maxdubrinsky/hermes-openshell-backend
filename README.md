# OpenShell terminal backend for Hermes

A Hermes Agent terminal backend that runs the terminal, file and code tools inside an
[NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) sandbox rather than on the host.
OpenShell enforces the isolation (Landlock filesystem rules, seccomp, gateway egress
policy). The plugin creates and tracks sandboxes and runs commands in them.

## Install

Requires Hermes >= 0.22.5 and the `openshell` CLI (on `PATH` or at
`~/.local/bin/openshell`), signed in to a running gateway.

```bash
hermes -p <profile> plugins install maxdubrinsky/hermes-openshell-backend --enable
cp ~/.hermes/profiles/<profile>/plugins/openshell/examples/policy.yaml ~/.hermes/openshell/policy.yaml   # then edit
hermes -p <profile> config set terminal.backend openshell
hermes -p <profile> config set terminal.openshell_image <image>   # or terminal.openshell_sandbox <name>
hermes -p <profile> config set terminal.openshell_policy ~/.hermes/openshell/policy.yaml
hermes -p <profile> config set terminal.openshell_workdir /sandbox
```

`config set` warns that the `openshell_*` keys are not recognized. That is expected for
plugin keys; the plugin reads them. Update later with
`hermes -p <profile> plugins update openshell`.

Always pass `-p`. The NousResearch/hermes-nvidia whole-profile sandbox plugin is also
named `openshell`, and installing one over the other in the same profile replaces it.
The two can't run in the same profile.

Each profile's sandboxes are labeled with that profile as owner, and the profile is part
of every sandbox name, so several profiles can use the backend on one gateway without
sharing sandboxes. `hermes openshell list/prune/rm` only touch the current profile's.

## Modes

| Mode | Config | Sandbox |
|---|---|---|
| fixed | `openshell_sandbox: <name>` | One sandbox you create yourself, shared by every session. Hermes never creates, stops or deletes it. |
| per-session | `openshell_image: <image>` | One sandbox per Hermes session, created from the image on first use. Takes precedence over `openshell_sandbox`. |

Per-session sandboxes are keyed by Hermes' container key. Desktop and gateway sessions
get `session:<key>`, CLI and cron runs share `default`, and delegated subagents use their
parent's key, so **subagents share the parent's sandbox**. The boundary is per session,
not per agent.

Names are `<prefix>-<sha256(profile, key)[:12]>`, so a restarted Hermes reattaches to its
sandboxes instead of leaking new ones.

## Configuration

All keys live under `terminal:` in the profile config.

```yaml
terminal:
  backend: openshell
  openshell_image: registry.example.com/my-dev-image:latest
  openshell_policy: ~/.hermes/openshell/policy.yaml  # OpenShell CLI policy (snake_case schema)
  openshell_workdir: /sandbox     # exec --workdir and default cwd (default /sandbox)
  openshell_prefix: hx            # sandbox name prefix
  openshell_gateway: ""           # gateway name, if not the CLI default
  openshell_idle: keep            # on idle/session cleanup: keep | stop
  openshell_ttl_hours: 48         # delete sandboxes unused this long (0 = never)
  openshell_ready_timeout: 300    # seconds to wait for Ready
  openshell_providers: []         # credential providers to attach (--provider)
  openshell_env: {}               # non-secret env (--env)
  openshell_policy_advisor: true  # expose http://policy.local to the agent
  openshell_approval_mode: manual # manual | auto (OpenShell proposal_approval_mode)
  openshell_sync: true            # mirror attachments and caches into the sandbox
  openshell_sync_base: /sandbox/.hermes  # where they land (must be writable)
  openshell_export_max_mb: 50     # size cap for sandbox_export
  container_cpu: 4                # --cpu
  container_memory: 16384         # --memory, in MB
  container_persistent: true      # false deletes the session's sandbox on cleanup
```

The policy file uses the CLI schema (`filesystem_policy`, `network_policies`), not the
camelCase SDK schema. The CLI rejects the SDK form with `unknown field 'filesystem'`.
`examples/policy.yaml` is a starting point: read-only PyPI and GitHub, writable `/tmp`
and `/sandbox`. Network rules match exact binary paths, so check that every `binaries:`
path exists in your image. A wrong path fails as a denied request, not as a policy error.

`OPENSHELL_SANDBOX`, `OPENSHELL_GATEWAY` and `OPENSHELL_IMAGE` override config. The
`image` argument Hermes passes to backends is ignored. Only `openshell_image` selects
the image.

## Lifecycle

| Event | Per-session behavior |
|---|---|
| First command in a session | Get the sandbox, create it (`--detach`) if missing, start it if Stopped, replace it if Error/Completed, then wait for Ready |
| Idle reaper or session close | `openshell_idle`: keep (default) or stop |
| `cleanup(force_remove=True)` | Delete |
| Every 30 minutes, per process | Delete sandboxes unused for `openshell_ttl_hours` |

On the Kubernetes driver only the `/sandbox` volume survives a stop. The image
filesystem, including anything under `/workspace`, resets on start, and the driver has
no suspend/resume. That is why `keep` is the default.

Sandboxes are labeled `hermes.managed=true` and `hermes.owner=<profile>`, with
annotations `hermes.task-key` and `hermes.image`. Last-use times are stored in
`$HERMES_HOME/openshell/sessions.json`, which is file-locked and shared between the CLI
and gateway processes.

```bash
hermes openshell list                      # this profile's per-session sandboxes
hermes openshell prune [--ttl-hours N] [--dry-run]
hermes openshell rm <name>... | --all      # only sandboxes this profile manages
```

On a multiplexed gateway, core qualifies a non-default profile's session keys as
`profile:<name>:...`. The plugin takes the owner from that prefix when present, so a
sandbox is always labeled with the profile whose session created it.

## Moving files

| Direction | How |
|---|---|
| Host to sandbox, automatic | The profile's staging and cache dirs (`attachments/`, `images/`, `composer-pastes/`, `cache/*`) are mirrored to `openshell_sync_base`. Core rewrites attachment paths to that base before the agent sees them, so a PDF or zip dropped into the desktop opens with the agent's file tools. Changed files go up as one tar, checked at most every 5 seconds before a command runs; files removed on the host are removed in the sandbox. |
| Sandbox to user | The `sandbox_export` tool (toolset `sandbox_files`) copies one file into the profile's document cache and returns `MEDIA:<host path>`, which every surface can deliver, the desktop included. |
| Operator, either way | `hermes openshell download <target> <sandbox_path> [dest]` and `hermes openshell upload <target> <local_path> [sandbox_dest]`. |

Only Hermes-staged files are synced in. Credentials and skills never are, and the agent
has no tool that pulls arbitrary host files into the sandbox. If `openshell_sync_base`
isn't writable under the policy, the backend logs one warning and runs without sync.

`sandbox_export` follows links first, then accepts only a regular file under the working
directory, `/sandbox` or `/tmp`, not on core's credential denylist and not one of Hermes'
own scratch files (`hermes-snap-*` and friends), up to `openshell_export_max_mb`. Exported
copies are named `openshell_export_*` and are not synced back in. Messaging platforms can
also deliver a `MEDIA:/sandbox/...` path directly: core fetches it through the exec channel.

For the CLI, `<target>` is a sandbox name, any unique part of its session key (a session
id is enough), or `latest`. Only this profile's sandboxes, or the fixed
`openshell_sandbox`, are accepted.

```bash
hermes -p <profile> openshell download 20261207_185630 /sandbox/out/report.csv .
hermes -p <profile> openshell upload latest ./data.parquet /sandbox/in/
```

## Network access requests

When `openshell_policy_advisor` is on, each per-session sandbox gets
`agent_policy_proposals_enabled=true` and the configured `proposal_approval_mode` once it
is Ready. Settings are applied once per sandbox per process and re-checked on reattach.
The agent can then reach `http://policy.local` without a network rule:

| Route | Returns |
|---|---|
| `GET /v1/policy/current` | Effective policy, including provider rules |
| `GET /v1/denials?last=10` | Recent denials, newest first, query strings redacted |
| `POST /v1/proposals` | Submits an add-rule proposal, returns chunk ids |
| `GET /v1/proposals/{id}`, `.../wait?timeout=300` | Proposal status; `/wait` blocks until decided |

The plugin also registers a tool, `sandbox_request_access` (toolset `sandbox_network`).
The agent passes host, binary, method, path and intent. The tool submits the proposal
and shows the operator the rule and the prover's verdict as a chat prompt. Only an
explicit yes runs `openshell rule approve`, and the tool then waits for
`policy_reloaded`. The agent can't approve its own request. In a session with nobody
to answer, the proposal stays pending.

OpenShell also drafts proposals on its own from blocked connections. Those drafts are L4
(binary to host:port, with no method or path), so approving one opens more than an
agent's L7 proposal does. Narrow it by hand if it's broader than the task needs:

```bash
openshell rule get <sandbox> --status pending
openshell rule approve <sandbox> --chunk-id <id>
openshell rule reject <sandbox> --chunk-id <id> --reason "..."
```

The agent works better with a skill that explains this flow: check `/v1/denials`, ask
for one method on the narrowest path, and narrow once if rejected. No skill is included
here.

If the policy makes `/` read-only, OpenShell can't install its built-in agent guide (the
supervisor logs `Read-only file system`) unless the image already has
`/etc/openshell/skills`.

## Operator dashboard API

`dashboard/plugin_api.py` mounts at `/api/plugins/openshell-sandboxes/` on the Hermes
backend while the plugin is enabled. It lists the profile's sandboxes and serves their
pending and decided rules (with approve/reject), effective policy and revisions, and
gateway logs. It goes through the existing authenticated Hermes connection, so the
OpenShell gateway is never exposed. It refuses sandboxes this profile doesn't manage.
The desktop UI that calls it is not in this repo.

## How commands run

Each command is `openshell sandbox exec -n <sandbox> --workdir <workdir> --no-tty -- bash ...`.
The environment calls `init_session()` in its constructor, as the built-in backends do,
so a snapshot at `/tmp/hermes-snap-<session>.sh` in the sandbox carries cwd and exported
variables across calls.

## Layout

| File | Contents |
|---|---|
| `sessions.py` | Sandbox lifecycle (naming, ensure, release, list, prune) over the `openshell` CLI. No Hermes imports, so other callers can reuse it. |
| `transfer.py` | Upload, download, tar push and file checks over the `openshell` CLI (no Hermes imports) |
| `owner.py` | Which profile owns a sandbox |
| `__init__.py` | The terminal backend: config, environment (including file sync), provider |
| `cli.py` | `hermes openshell` subcommands |
| `policy_tool.py` | The `sandbox_request_access` tool |
| `export_tool.py` | The `sandbox_export` tool |
| `sandbox_view.py` | Operator view behind the dashboard API (no Hermes or FastAPI imports) |
| `dashboard/` | Dashboard API manifest and routes |
| `examples/policy.yaml` | Example sandbox policy |
| `tests/` | Unit tests for `sandbox_view.py`, `transfer.py`, target and owner resolution |

## Limitations

- File tools run in the sandbox, so paths are sandbox paths. On the desktop, deliver a
  sandbox file through `sandbox_export`; a bare `MEDIA:/sandbox/...` line only works on
  messaging platforms.
- Every session sandbox of a profile receives all of that profile's attachments, as with
  the Docker and SSH backends.
- Anything the policy blocks (a host, a syscall, a path) fails as an ordinary command
  error.
- The backend runs in-process, so Hermes refuses it under `plugins.isolation: host`.
