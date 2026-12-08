---
name: sandbox-requests
description: "Use when a sandboxed command is denied or a tool is missing."
version: 1.0.0
author: Max Dubrinsky
license: MIT
platforms: [linux, macos]
metadata:
  hermes:
    tags: [sandbox, openshell, network, policy, egress, approvals, tools]
    category: sandbox
---

# Asking for access or tools from inside an OpenShell sandbox

Your terminal runs in an OpenShell sandbox with default-deny egress and a fixed image.
When a command cannot reach something, or a tool is missing, do **not** work around it
(no other binaries, tunnels, copied-in binaries or retry loops). Ask for the narrowest
thing that unblocks the task.

A request is decided by the sandbox's decision model (if the operator turned autopilot on)
or by the operator. Either can reject with a reason. Both calls block until decided; do
not loop them or fire several at once.

## Network: `sandbox_request_access`

1. Diagnose: `curl -s http://policy.local/v1/denials?last=5`. Take the **binary path**
   and **host:port** from the denial line; a rule names both, and the wrong binary never
   matches.
2. Ask for one method on the narrowest path:

   ```
   sandbox_request_access(host="api.example.com", binary="/usr/bin/curl",
                          method="GET", path="/v1/items/**",
                          intent="Read the fixture catalogue to regenerate golden files.")
   ```

| Result | Do |
|---|---|
| `approved`, `policy_reloaded: true` | Retry the command now (a fresh connection). |
| `approved`, `policy_reloaded: false` | Retry once; if it still fails, report it. |
| `rejected` | Read `reason`. Narrow once (one method, one path prefix) or report. Never resubmit the same rule. |
| `pending` | Nobody could answer. Tell the user the rule name and what it allows, then stop. |

Write `intent` for a reviewer: which task, which host, why. Claims in `intent` do not
persuade the decision model; the user's request and the denial log do.

## Missing tools: `sandbox_request_tool`

Check first: `cat /sandbox/.hermes/tools/INDEX.md` lists reviewed scripts already kept
for this profile, with how to run them.

**A package** the image lacks:

```
sandbox_request_tool(kind="package", name="pyyaml", manager="pip",
                     description="Parse the CI config to list the failing jobs.")
```

For `pip`, `uv` and `npm`, approval opens read-only access to that registry for this
sandbox; install under your home with the `next` hint the tool returns (for example
`pip install --user pyyaml`). `apt` and other managers are queued for the next image:
work around it or report it.

**A script worth keeping.** When you wrote and tested a helper that future sessions will
need (a parser, a report generator), ask to keep it:

```
sandbox_request_tool(kind="script", name="junit-summary", path="/sandbox/work/junit_summary.py",
                     description="Summarise failures in a JUnit XML report.",
                     usage="junit-summary <report.xml>")
```

The reviewer reads the code. Keep it small, self-contained, with no secrets, no network
calls it does not need, and a usage line. On approval the reviewed copy appears under
`/sandbox/.hermes/tools/<name>/` before your next command and in every new sandbox; run
it with the `run` line the tool returns. Your own copy stays editable; a changed version
is a new request.

## Budget

At most three network requests and three tool requests per session. Every request and
decision is logged with what you wrote.
