# openshell backend for Hermes

Runs Hermes' terminal, file and code tools inside an OpenShell sandbox instead of on
the host. OpenShell owns the isolation (Landlock filesystem rules, seccomp, gateway
egress policy); Hermes just drives an exec channel into it.

## Modes

| Mode | Config | Sandbox |
|---|---|---|
| fixed | `terminal.openshell_sandbox: <name>` | one sandbox you created out of band, shared by every session; never created/stopped/deleted by Hermes |
| per-session | `terminal.openshell_image: <image>` | one sandbox per Hermes session key, created from the image on first use; wins over `openshell_sandbox` |

Per-session keys are Hermes' own container keys: desktop/gateway sessions get
`session:<key>`, CLI/cron runs share `default`, and delegated subagents resolve to their
parent's key, so they share its sandbox. Names are deterministic
(`<prefix>-<sha256(profile, key)[:12]>`), so a restarted Hermes reattaches instead of leaking.

```yaml
terminal:
  backend: openshell
  openshell_image: openshell-docs-registry:5000/nhx-unit-tests:c43ca48f3
  openshell_policy: ~/.hermes/openshell/nhx-dev-policy.yaml   # CLI schema (snake_case)
  openshell_workdir: /workspace   # exec --workdir + default cwd (default /sandbox)
  openshell_prefix: hx
  openshell_idle: keep            # idle/session cleanup: keep | stop
  openshell_ttl_hours: 48         # background reap of unused sandboxes (0 = never)
  openshell_providers: []         # credential providers to attach (--provider)
  openshell_env: {}               # non-secret env (--env)
  openshell_policy_advisor: true  # give the agent http://policy.local (default true)
  openshell_approval_mode: manual # manual | auto (OpenShell's proposal_approval_mode)
  container_cpu: 4                # --cpu
  container_memory: 16384         # --memory, MB
  container_persistent: true      # false: delete the session's sandbox on cleanup
```

## Policy advisor (network access requests)

Every per-session sandbox gets `agent_policy_proposals_enabled=true` and
`proposal_approval_mode` applied right after it is Ready (`SessionSandboxes.apply_settings`,
once per sandbox per process; a reattached sandbox is re-checked). That gives the agent a
capability API at `http://policy.local` — no network rule needed:

| Route | Answers |
|---|---|
| `GET /v1/policy/current` | effective policy (including provider-contributed rules) |
| `GET /v1/denials?last=10` | recent denials, newest first, query strings redacted |
| `POST /v1/proposals` | submit an add-rule proposal, returns chunk ids |
| `GET /v1/proposals/{id}` / `…/wait?timeout=300` | pending/approved/rejected; `/wait` until decided |

The agent side is the `sandbox-policy-requests` skill (`~/.hermes/skills/`): diagnose from
`/v1/denials`, propose one method on the narrowest path, wait, narrow once if rejected.

The in-chat approval path is the plugin's own tool, `sandbox_request_access` (toolset
`sandbox_network`, see `policy_tool.py`): the agent passes host/binary/method/path/intent, the
tool submits the proposal, shows the operator the rule **and the prover verdict** as a normal
chat prompt, and only on an explicit yes runs `openshell rule approve` and waits for
`policy_reloaded`. It blocks on the prompt, so the agent cannot grant itself access — and in a
session where nobody can answer it leaves the proposal pending instead of deciding. The panel
below is for everything the agent did *not* ask through the tool: OpenShell's own L4 drafts,
and proposals from sessions that were unattended when they asked.

OpenShell also drafts proposals by itself from blocked connections, so a sandbox whose policy
denies a host will show pending drafts even when the agent never asks. Review them with
`openshell rule get <sandbox> --status pending`, then `rule approve <sandbox> --chunk-id <id>`
or `rule reject <sandbox> --chunk-id <id> --reason "…"`.

`~/.hermes/openshell/policy-watch/` is the operator's live surface for that queue —
`server.py` polls every managed sandbox and serves `pending.html` on 127.0.0.1:8797 with
approve/reject buttons:

```bash
python3 ~/.hermes/openshell/policy-watch/server.py --owner default   # --port 8797
```

Two things to know:

- **Drafts are L4** (binary → host:port, no method/path). Approving one is wider than the
  agent-proposed L7 rules; prefer re-scoping by hand when the draft is broader than the task.
- **The in-image guide does not install** under this filesystem policy: the supervisor logs
  `Failed to install sandbox agent skill on toggle-on error=Read-only file system`. With
  `read_only: /`, OpenShell cannot create `/etc/openshell/skills` (the Landlock rule only
  helps if the image already ships that directory). The Hermes-side skill is the instruction
  channel for that reason.

Env overrides win over config: `OPENSHELL_SANDBOX`, `OPENSHELL_GATEWAY`, `OPENSHELL_IMAGE`.
The `image` Hermes passes to backends is ignored; only `openshell_image` picks the image.

## Lifecycle

| Event | per-session behaviour |
|---|---|
| first command of a session | `get` → create (`--detach`) / `start` if Stopped / replace if Error/Completed, then wait for Ready |
| idle reaper / session close (`cleanup()`) | `openshell_idle`: keep (default) or stop |
| `cleanup(force_remove=True)` | delete |
| every 30 min per process | delete sandboxes unused for `openshell_ttl_hours` |

**What survives `stop`:** on the kubernetes driver only the sandbox volume `/sandbox`
persists; the image filesystem (including `/workspace`) resets on start, and suspend /
resume are not supported. That is why `keep` is the default.

`last_used` lives in `$HERMES_HOME/openshell/sessions.json` (file-locked, shared by CLI
and gateway processes); sandboxes carry labels `hermes.managed=true`,
`hermes.owner=<profile>` and annotations `hermes.task-key`, `hermes.image`.

```bash
hermes openshell list                    # this profile's per-session sandboxes
hermes openshell prune [--ttl-hours N] [--dry-run]
hermes openshell rm <name>... | --all    # only names this profile manages
```

## How commands run

`openshell sandbox exec -n <sandbox> --workdir <workdir> --no-tty -- bash ...` per command.
The environment calls `init_session()` in its constructor (as the built-in backends do):
the session snapshot (`/tmp/hermes-snap-<session>.sh` in the sandbox) carries cwd and
exported variables across calls even though every exec is a fresh process.

## Layout

- `sessions.py`: sandbox lifecycle (name, ensure, release, list, prune) over the
  `openshell` CLI, with **no Hermes imports**, so another caller (a tool service that
  provisions sandboxes per session) can reuse it.
- `__init__.py`: the Hermes terminal backend (config, environment, provider).
- `cli.py`: `hermes openshell` subcommands.

## Limits worth knowing

- File tools go through `execute()`, so paths are sandbox paths. `MEDIA:` delivery of a
  sandbox file needs `openshell sandbox download` first.
- Anything the sandbox policy blocks (a host, a syscall, a path) fails as a command
  error, which is the point.
- `plugins.isolation: host` would make Hermes refuse the backend; it runs in-process.
