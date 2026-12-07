"""In-chat network-access requests for OpenShell sandboxes.

``sandbox_request_access`` is the agent's one call when a command is blocked: it proposes a
narrow L7 rule at the sandbox's ``http://policy.local`` API, puts the rule (plus the prover's
verdict) in front of the operator as a normal chat prompt, and — only on an explicit yes —
approves it with ``openshell rule approve`` and waits for the sandbox to load it.

Why a tool and not just the HTTP API: the approval must come from the human, not the agent
that wants the capability. The prompt here is the same session-scoped primitive Hermes uses
for dangerous-command confirmation (``tools.approval_prompt.request_elicitation_consent``),
so a session where nobody can answer fails closed: the proposal is left pending for
``openshell rule get <sandbox> --status pending`` / the policy-watch panel instead of being
silently granted or silently denied.

Everything else the advisor offers stays available to the agent over HTTP — reading
``/v1/policy/current`` and ``/v1/denials`` needs no operator.
"""
from __future__ import annotations

import json
import logging
import re
import subprocess
from typing import Any

from .sessions import OpenShellError

logger = logging.getLogger(__name__)

TOOLSET = "sandbox_network"
TOOL = "sandbox_request_access"

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")

SCHEMA = {
    "name": TOOL,
    "description": (
        "Ask the operator to allow ONE narrow network rule in this session's OpenShell sandbox. "
        "Use it when a command was denied (check http://policy.local/v1/denials first): pass the "
        "denied binary, host, port, and the single HTTP method and path the task needs. It submits "
        "the rule, shows the operator the prover verdict, blocks for their decision in chat, and "
        "on approval waits until the sandbox has loaded the rule so the command can be retried. "
        "Push/publish endpoints, TCP-only rules, loopback and cloud-metadata targets cannot be granted."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string", "description": "DNS name only, no scheme, port, or path."},
            "binary": {"type": "string",
                       "description": "Absolute path of the denied binary, e.g. /usr/bin/curl."},
            "intent": {"type": "string",
                       "description": "One sentence for the operator: which task needs this, and why this host."},
            "port": {"type": "integer", "default": 443},
            "method": {"type": "string", "enum": list(_METHODS), "default": "GET"},
            "path": {"type": "string", "default": "/**",
                     "description": "Path glob to allow, as narrow as the task allows."},
            "rule_name": {"type": "string",
                          "description": "Optional rule name; derived from host/method when omitted."},
        },
        "required": ["host", "binary", "intent"],
    },
}


def _fail(message: str, **extra: Any) -> str:
    return json.dumps({"status": "error", "error": message, **extra})


def _validate(args: dict) -> tuple[dict | None, str]:
    host = str(args.get("host") or "").strip().lower()
    binary = str(args.get("binary") or "").strip()
    intent = str(args.get("intent") or "").strip()
    method = str(args.get("method") or "GET").strip().upper()
    path = str(args.get("path") or "/**").strip()
    try:
        port = int(args.get("port") or 443)
    except (TypeError, ValueError):
        return None, "port must be an integer"
    if not _HOST_RE.match(host) or ".." in host:
        return None, "host must be a bare DNS name (no scheme, port, path, or wildcard)"
    if host.replace(".", "").isdigit() or host.startswith("169.254") or host == "localhost":
        return None, "literal IPs, link-local and loopback names cannot be requested"
    if not binary.startswith("/"):
        return None, "binary must be an absolute path"
    if not intent:
        return None, "intent is required: it is what the operator reads"
    if method not in _METHODS:
        return None, f"method must be one of {', '.join(_METHODS)}"
    if not path.startswith("/"):
        return None, "path must start with /"
    if not (1 <= port <= 65535):
        return None, "port out of range"
    rule_name = str(args.get("rule_name") or "").strip()
    if not rule_name:
        slug = re.sub(r"[^a-z0-9]+", "_", f"{host}_{method.lower()}").strip("_")
        rule_name = f"agent_{slug}"[:63]
    return {
        "host": host, "port": port, "method": method, "path": path,
        "binary": binary, "intent": intent[:300], "rule_name": rule_name,
    }, ""


class _Sandbox:
    """The session's sandbox, through the CLI (argv only, never a shell string)."""

    def __init__(self, name: str, exe: str, gateway: str = ""):
        self.name = name
        self.exe = exe or "openshell"
        self.gateway = gateway or ""

    def _argv(self, args: list[str]) -> list[str]:
        argv = [self.exe]
        if self.gateway:
            argv += ["-g", self.gateway]
        argv += ["sandbox", "exec", "-n", self.name, "--no-tty", "--"]
        return argv + args

    def exec(self, args: list[str], timeout: float = 60) -> str:
        proc = subprocess.run(self._argv(args), capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
        if proc.returncode != 0:
            raise OpenShellError((proc.stderr or proc.stdout).strip()[:400] or "exec failed")
        return proc.stdout

    def curl_json(self, method: str, url: str, payload: dict | None = None,
                  timeout: float = 60) -> dict:
        args = ["curl", "-sS", "-m", str(int(timeout - 5)), "-X", method, url]
        if payload is not None:
            args += ["-H", "content-type: application/json", "-d", json.dumps(payload)]
        out = self.exec(args, timeout=timeout)
        try:
            return json.loads(out)
        except ValueError:
            raise OpenShellError(f"policy.local returned non-JSON: {out[:200]}")

    def rule(self, args: list[str], timeout: float = 90) -> str:
        argv = [self.exe]
        if self.gateway:
            argv += ["-g", self.gateway]
        proc = subprocess.run(argv + args, capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
        if proc.returncode != 0:
            raise OpenShellError((proc.stderr or proc.stdout).strip()[:400] or "rule failed")
        return proc.stdout.strip()


def _can_ask() -> bool:
    """Whether this turn has a human who can see a prompt."""
    try:
        from tools import approval_context as ctx
        return not (ctx._no_user_can_answer() or ctx._is_single_query_approval_context())
    except Exception:  # older/newer Hermes: assume yes and let the prompt fail closed
        return True


def _ask(rule: dict, verdict: str, sandbox: str) -> str:
    from tools.approval_prompt import request_elicitation_consent
    message = (f"{rule['binary']} -> {rule['host']}:{rule['port']} "
               f"{rule['method']} {rule['path']} in {sandbox}")
    description = "\n".join([
        f"Task: {rule['intent']}",
        f"Rule: {rule['rule_name']}",
        f"Allows: {rule['method']} {rule['path']} on {rule['host']}:{rule['port']} "
        f"from {rule['binary']} only.",
        f"Prover: {verdict or 'unknown'}",
        "Nothing else changes; the rule can be removed with `openshell rule` or the policy file.",
    ])
    return request_elicitation_consent(message, description,
                                       title="Allow network access in this sandbox?",
                                       surface="sandbox-policy")


def _handler(args: dict, task_id: str | None = None, **_: Any) -> str:
    rule, problem = _validate(args or {})
    if rule is None:
        return _fail(problem)
    try:
        try:
            from terminal_backends.lifecycle import ensure_task_env
        except ImportError:
            from tools.terminal_tool_lifecycle import ensure_task_env
        env = ensure_task_env(task_id)
    except Exception as exc:
        return _fail(f"no session environment: {exc}")
    name = getattr(env, "sandbox", "")
    if not name:
        return _fail("this session is not running in an OpenShell sandbox")
    sb = _Sandbox(name, getattr(env, "exe", "") or "", getattr(env, "gateway", "") or "")

    proposal = {
        "intent_summary": rule["intent"],
        "operations": [{"addRule": {"ruleName": rule["rule_name"], "rule": {
            "name": rule["rule_name"],
            "endpoints": [{
                "host": rule["host"], "port": rule["port"], "protocol": "rest",
                "enforcement": "enforce",
                "rules": [{"allow": {"method": rule["method"], "path": rule["path"]}}],
            }],
            "binaries": [{"path": rule["binary"]}],
        }}}],
    }
    try:
        submitted = sb.curl_json("POST", "http://policy.local/v1/proposals", proposal)
    except Exception as exc:
        return _fail(f"could not submit the proposal: {exc}")
    if submitted.get("error") == "feature_disabled":
        return _fail("the policy advisor is disabled in this sandbox "
                     "(agent_policy_proposals_enabled); report it, do not retry")
    ids = submitted.get("accepted_chunk_ids") or []
    if not ids:
        return _fail("proposal refused by the sandbox",
                     reasons=submitted.get("rejection_reasons") or [])
    chunk = ids[0]

    status: dict = {}
    try:
        status = sb.curl_json("GET", f"http://policy.local/v1/proposals/{chunk}", timeout=30)
    except Exception:  # the verdict is nice to show, not required
        pass
    verdict = status.get("validation_result") or ""

    if not _can_ask():
        logger.info("sandbox-policy: proposal %s left pending (no one can answer)", chunk)
        return json.dumps({
            "status": "pending", "chunk_id": chunk, "sandbox": name, "rule": rule["rule_name"],
            "prover": verdict,
            "note": "No operator can answer in this session. The rule is queued: the operator "
                    "approves it from the pending queue (openshell rule get <sandbox> --status "
                    "pending / policy-watch), then retry the command.",
        })

    try:
        decision = _ask(rule, verdict, name)
    except Exception as exc:
        logger.warning("sandbox-policy: prompt failed: %s", exc)
        decision = "cancel"

    if decision == "accept":
        try:
            out = sb.rule(["rule", "approve", name, "--chunk-id", chunk])
        except Exception as exc:
            return _fail(f"approval failed: {exc}", chunk_id=chunk)
        reloaded = False
        try:
            final = sb.curl_json("GET", f"http://policy.local/v1/proposals/{chunk}/wait?timeout=45",
                                 timeout=60)
            reloaded = bool(final.get("policy_reloaded"))
        except Exception:
            pass
        return json.dumps({"status": "approved", "chunk_id": chunk, "sandbox": name,
                           "rule": rule["rule_name"], "policy_reloaded": reloaded,
                           "output": out[:200],
                           "next": "retry the blocked command; the rule is live now" if reloaded
                                   else "approved, but the sandbox has not confirmed the reload; retry once"})
    if decision in ("decline", "reject"):
        reason = ("Declined by the operator in chat." if decision == "decline" else "Rejected.")
        try:
            sb.rule(["rule", "reject", name, "--chunk-id", chunk, "--reason", reason])
        except Exception as exc:
            logger.warning("sandbox-policy: reject failed: %s", exc)
        return json.dumps({"status": "rejected", "chunk_id": chunk, "rule": rule["rule_name"],
                           "note": "The operator declined. Do not resubmit the same rule; narrow it "
                                   "or report the blocker."})
    return json.dumps({"status": "pending", "chunk_id": chunk, "rule": rule["rule_name"],
                       "note": "The prompt was not answered; the rule stays pending for the operator."})


def register_tools(ctx) -> None:
    ctx.register_tool(name=TOOL, toolset=TOOLSET, schema=SCHEMA, handler=_handler,
                      description="Ask the operator for one narrow sandbox network rule.",
                      emoji="🔐")
