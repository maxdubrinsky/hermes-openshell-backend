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
  openshell_autopilot: "off"      # default decision-model mode per sandbox: off | advise | auto
  openshell_autopilot_reject: true  # false: the model may only approve or escalate
  openshell_judge_model: ""       # set to judge with a /v1/systemone decision model (see Autopilot)
  openshell_kanban_gate: true     # gate kanban_create (approve) and block kanban_unblock
  openshell_blocked_tool_requests: []   # extra Hermes tool/toolset names disallowed in tool_access
  openshell_auto_approve_toolsets: []   # tool/toolset names autopilot may auto-approve (default: none)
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

The plugin registers `sandbox_request_access` (toolset `sandbox_network`). The agent
passes host, binary, method, path and intent. The tool submits an L7 proposal, then:

1. If the sandbox's autopilot is on, the decision model judges it (see below).
2. Otherwise, or when the model escalates, the operator gets a site card in the chat:
   Allow, or Deny with a reason for the agent. The same Allow / Deny buttons are on the
   native notification. The card shows the prover verdict and any autopilot advice.

Only an Allow (or an autopilot approval) runs `openshell rule approve`; the tool then
waits for `policy_reloaded`. The agent can't approve its own request. In a session with
nobody to answer, the proposal stays pending in the sandbox's request list.

OpenShell also drafts proposals on its own from blocked connections (L4, or L7
`access=read-only` on newer gateways). They have no chat card; the desktop sidebar and
its notifications cover them.

The plugin registers a skill, `openshell:sandbox-requests`
(`skills/sandbox-requests/SKILL.md`), that tells the agent how to use both request tools.

If the policy makes `/` read-only, OpenShell can't install its built-in agent guide (the
supervisor logs `Read-only file system`) unless the image already has
`/etc/openshell/skills`.

## Tool requests and Hermes tool access

`sandbox_request_tool` and `sandbox_use_tool` (toolset `sandbox_tools`) cover three kinds:

| Kind | Approval does |
|---|---|
| `package` (`pip`, `uv`, `npm`) | Grants that sandbox GET/HEAD on the registry for the package manager's own binaries, so the agent installs the package under its home. Also adds it to the image backlog. |
| `package` (`apt`, `other`) | Adds it to the image backlog only. |
| `script` | Copies the reviewed bytes (sha256-pinned) into `<home>/openshell/tools/<name>/`. Every sandbox of the profile gets the library under `<sync_base>/tools/`, with an `INDEX.md`. Edits in a sandbox never change the library copy. |
| `tool_access` | Grants THIS sandbox session-scoped access to a disabled Hermes tool or toolset (`browser`, `image_gen`, `tts`, etc.), revocable anytime from the sidebar without touching `config.yaml`. The agent discovers disabled tools with `sandbox_use_tool(action="available")` and invokes granted tools immediately with `sandbox_use_tool(action="call", ...)` (no restart, no prompt-cache break). |

Requests go through the same autopilot, chat card and sidebar as network rules. Because
`tool_access` runs outside the sandbox, the deterministic gate requires operator approval
unless a toolset is listed in `openshell_auto_approve_toolsets`. The library sync rides the
attachment sync, so script libraries need `openshell_sync: true`.

## Kanban gate

When the built-in `kanban` toolset is enabled on a sandboxed profile so agents can schedule
work on unsandboxed profiles (such as `host`), the plugin's `pre_tool_call` hook
(`kanban_gate.py`, enabled by default via `openshell_kanban_gate: true`):

- blocks `kanban_unblock` unconditionally
- validates `kanban_create` assignees against profiles on disk and routes every
  `kanban_create` through the human-approval gate with a per-task `rule_key` (assignee +
  title/body digest), failing closed in unattended runs

## Autopilot

Each sandbox has a mode: `off` (default), `advise` or `auto`. Set it from the sidebar,
`hermes openshell autopilot <sandbox> <mode>`, or `openshell_autopilot` for the default.
A mode never changes the policy file or other sandboxes; grants stay revocable.

The decision runs in three steps:

1. A deterministic gate (`judge.py`) decides what a model may never approve: prover
   findings, L4 rules, methods other than GET/HEAD/OPTIONS, ports other than 80/443,
   IP literals, wildcard, single-label or internal-looking hosts, apt packages, scripts
   over 32 KiB, and package names one or two edits from a popular package or from a name
   in the user's message (typo-squats). The gate never approves anything itself.
2. The model gets the structured request, the sandbox's recent denials and the user's
   latest message. The agent's own text is marked as the requester's claim. It answers
   approve, reject or escalate, with a reason the agent sees.
3. In `auto` the verdict is applied; an approval the gate blocks becomes an escalation.
   In `advise` the verdict is only shown. A model error or unparsable reply escalates.

### Choosing the judge

**A System One decision model** (`POST /v1/systemone`: TypeSafe Jev, NVIDIA Nemotron
Decide, or any LiteLLM / vLLM deployment of that API). It returns probabilities instead of
text, in well under a second, and never refuses to judge. Set the model:

```bash
hermes config set terminal.openshell_judge_model nemotron-decide   # or jev-latest
```

| `openshell_judge_model` | Endpoint | Key, first one set |
|---|---|---|
| `jev-latest`, `jev-preview`, `jev-1.14.0` | `https://api.typesafe.ai/v1/systemone` | `TYPESAFE_API_KEY` |
| `nemotron-decide` | `https://inference-api.nvidia.com/v1/systemone`, model `nvidia/nvidia/nemotron-decide` | `INFERENCE_NVIDIA_API_KEY`, `NVIDIA_INFERENCE_API_KEY`, then the key Hermes stores for that endpoint |
| `nemotron-deciffusion` | same, model `nvidia/nemotron-deciffusion/nemotron-deciffusion-8b` | same |
| anything else | `openshell_judge_url` (required) | `openshell_judge_key_env`, then the key Hermes stores for that endpoint |

`openshell_judge_url` (base URL or the full `/systemone` URL) and `openshell_judge_key_env`
(an env-var name, read from the profile's `.env` or secret source) override the table.
Keys are never written to config.

The judge asks one request's worth of yes/no (`noul`) questions in a single call: is it
needed for the user's task, could it send data out, is the host a known service, is it
broader than needed, is the package legitimate, does the script touch secrets or the
network. The plugin combines the answers:

- **reject** when any danger signal reaches `openshell_judge_reject_at` (default 0.9)
- **approve** when "needed" reaches `openshell_judge_approve_at` (default 0.85), every
  danger signal is at most 1 minus that, and "broader than needed" is under 0.5
- **escalate** otherwise

The probabilities are kept with the verdict and shown in its reason. Jev is more cautious
than Nemotron Decide (it escalates broad `/**` drafts on package indexes that Decide
approves); tune the thresholds per model.

**A chat model** (the default when `openshell_judge_model` is unset):
Hermes' auxiliary client, task `openshell_judge`. Pick it with
`hermes config set auxiliary.openshell_judge.provider <p>` and `...model <m>`. It writes its
own reason. Claude-family judges can return an empty `content_filter` reply on exfil-shaped
requests; that escalates as suspicious. Force it with `openshell_judge: llm`.

`hermes openshell autopilot` prints the active judge; so does `GET /health`.

Agent requests are judged inline by the tool. Drafts and leftover requests are judged by
a background sweep in the desktop backend, or headless with
`hermes openshell judge --watch`. `hermes openshell requests` lists what is pending.

## Desktop

`desktop-plugin/openshell-sandboxes/plugin.js` is the desktop half. It installs on the
machine that runs the Hermes desktop app (not the station). Copy it to
`~/.hermes/desktop-plugins/openshell-sandboxes/plugin.js` there; the folder name must stay
`openshell-sandboxes` so it reaches this plugin's API. It adds:

- a **Sandbox** pane on the right that follows the focused chat: its sandbox's pending
  requests (Allow / Deny with a reason / Ask autopilot / view a script), decisions you can
  revoke, recent denials, and the autopilot mode
- native notifications for requests no chat card covers, with Allow / Deny buttons
  (signed macOS builds) and a click that opens the chat; an in-app toast when Hermes is
  focused
- a status-bar count and a **Sandboxes** page with every sandbox, its policy and logs,
  the tool library and the image backlog

The pane only works for the profile that launched the desktop backend: Hermes serves a
user plugin's API from the launch profile.

## Operator dashboard API

`dashboard/plugin_api.py` mounts at `/api/plugins/openshell-sandboxes/` on the Hermes
backend while the plugin is enabled. It goes through the existing authenticated Hermes
connection, so the OpenShell gateway is never exposed. It refuses sandboxes this profile
doesn't manage. Routes are listed in the module docstring: sandboxes, rules
(approve/reject), policy, logs, `/attention`, `/sessions/{id}`, requests, denials,
autopilot, judge, tool requests and the tool library. A changed `plugin_api.py` loads on
the next backend restart.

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
| `policy_tool.py` | The `sandbox_request_access` tool and the shared card/session plumbing |
| `tool_request_tool.py` | The `sandbox_request_tool` and `sandbox_use_tool` broker tools |
| `toolreq.py` | Tool requests, session-scoped grants, the script library and the image backlog (no Hermes imports) |
| `kanban_gate.py` | `pre_tool_call` gate for `kanban_create` (approve) and `kanban_unblock` (block) |
| `judge.py` | Autopilot gate, prompt, verdict parsing, per-sandbox mode and ledger (no Hermes imports) |
| `systemone.py` | `/v1/systemone` client, questions and thresholds for decision-model judges (no Hermes imports) |
| `autopilot.py` | Runs the judge with Hermes' auxiliary model and applies verdicts |
| `grants.py` | Proposing and approving rules through `policy.local` and `openshell rule` |
| `store.py` | Locked JSON file shared across processes |
| `export_tool.py` | The `sandbox_export` tool |
| `sandbox_view.py` | Operator view behind the dashboard API (no Hermes or FastAPI imports) |
| `dashboard/` | Dashboard API manifest and routes |
| `desktop-plugin/` | The desktop pane, notifications and page |
| `skills/` | Agent-side instructions for the request tools |
| `examples/policy.yaml` | Example sandbox policy |
| `tests/` | Unit tests for `sandbox_view.py`, `transfer.py`, `judge.py`, `systemone.py`, `toolreq.py`, target and owner resolution |

## Limitations

- File tools run in the sandbox, so paths are sandbox paths. On the desktop, deliver a
  sandbox file through `sandbox_export`; a bare `MEDIA:/sandbox/...` line only works on
  messaging platforms.
- Every session sandbox of a profile receives all of that profile's attachments, as with
  the Docker and SSH backends.
- Anything the policy blocks (a host, a syscall, a path) fails as an ordinary command
  error.
- The backend runs in-process, so Hermes refuses it under `plugins.isolation: host`.
