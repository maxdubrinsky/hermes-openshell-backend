"""In-chat network-access requests for OpenShell sandboxes.

``sandbox_request_access`` is the agent's one call when a command is blocked: it proposes a
narrow L7 rule at the sandbox's ``http://policy.local`` API and then gets a decision:

1. **Autopilot** (``judge.py``): when the sandbox's mode is ``auto`` the decision model may
   approve (only rules the deterministic gate allows) or reject with a reason; in
   ``advise`` it only annotates the operator's card. Escalations fall through to 2.
2. **The operator**, as a site card in the chat (the desktop's ``kind: network`` approval:
   Allow / Deny with an optional reason, and the same two buttons on the native
   notification). Only an explicit Allow approves the rule with ``openshell rule approve``;
   the call then waits until the sandbox has loaded it.

The agent never holds the approve capability, and the call blocks, so it cannot fan prompts
out. A session where nobody can answer fails closed: the proposal stays pending for the
sandbox sidebar / ``openshell rule get <sandbox> --status pending``.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

from .grants import Advisor, l7_rule, rule_name

logger = logging.getLogger(__name__)

TOOLSET = "sandbox_network"
TOOL = "sandbox_request_access"

_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")

SCHEMA = {
    "name": TOOL,
    "description": (
        "Ask for ONE narrow network rule in this session's OpenShell sandbox. Use it when a "
        "command was denied (check http://policy.local/v1/denials first): pass the denied "
        "binary, host, port, and the single HTTP method and path the task needs. It submits "
        "the rule, gets a decision (the sandbox's decision model if enabled, otherwise the "
        "operator in chat), and on approval waits until the sandbox has loaded the rule so "
        "the command can be retried. A rejection carries a reason: narrow the request or "
        "report the blocker, do not resubmit the same rule. Push/publish endpoints, TCP-only "
        "rules, loopback and cloud-metadata targets cannot be granted."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "host": {"type": "string", "description": "DNS name only, no scheme, port, or path."},
            "binary": {"type": "string",
                       "description": "Absolute path of the denied binary, e.g. /usr/bin/curl."},
            "intent": {"type": "string",
                       "description": "One sentence for the reviewer: which task needs this, and why this host."},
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
        return None, "intent is required: it is what the reviewer reads"
    if method not in _METHODS:
        return None, f"method must be one of {', '.join(_METHODS)}"
    if not path.startswith("/"):
        return None, "path must start with /"
    if not (1 <= port <= 65535):
        return None, "port out of range"
    name = str(args.get("rule_name") or "").strip() or rule_name(host, method)
    return {"host": host, "port": port, "method": method, "path": path, "binary": binary,
            "intent": intent[:300], "rule_name": name[:63]}, ""


# ── session plumbing (shared with tool_request_tool) ────────────────────────────────────

def session_env(task_id: str | None):
    """``(env, error)``: the session's OpenShell environment."""
    try:
        try:
            from terminal_backends.lifecycle import ensure_task_env
        except ImportError:
            from tools.terminal_tool_lifecycle import ensure_task_env
        env = ensure_task_env(task_id)
    except Exception as exc:
        return None, f"no session environment: {exc}"
    if not getattr(env, "sandbox", ""):
        return None, "this session is not running in an OpenShell sandbox"
    return env, ""


def runner_for(env):
    """The autopilot runner for this environment's profile (None if it cannot be built)."""
    try:
        from hermes_constants import get_hermes_home
        from . import _terminal_config
        from .autopilot import build_runner
        from .owner import owner_for
        key = getattr(env, "_key", "") or ""
        return build_runner(home=get_hermes_home(), exe=getattr(env, "exe", "") or "openshell",
                            gateway=getattr(env, "gateway", "") or "",
                            owner=owner_for(key or None), cfg=_terminal_config())
    except Exception as exc:
        logger.warning("openshell: autopilot unavailable: %s", exc)
        return None


def current_session_key() -> str:
    """The calling turn's session key (``agent:<profile>:...:<session id>``), or ``""``."""
    try:
        from approval import context as actx
        key = actx.get_current_session_key(default="")
    except Exception:
        return ""
    return key if key and key != "default" else ""


def can_ask() -> bool:
    """Whether this turn has a human who can see a prompt."""
    try:
        from approval import context as ctx
    except ImportError:
        try:
            from tools import approval_context as ctx
        except ImportError:
            return True
    try:
        return not (ctx._no_user_can_answer() or ctx._is_single_query_approval_context())
    except Exception:  # older/newer Hermes: assume yes and let the prompt fail closed
        return True


def ask_operator(*, message: str, description: str, title: str, network: dict | None = None,
                 surface: str = "sandbox-policy") -> tuple[str, str]:
    """Show one approval card; returns ``(accept|decline|cancel, deny reason)``.

    In a gateway session (desktop, messaging) a *network* card is raised as the desktop's
    ``kind: network`` site card: Allow / Deny with a reason, mirrored as notification
    buttons. Anything else goes through Hermes' elicitation consent (once / deny).
    """
    if network is not None:
        try:
            from approval import context as actx
            from approval import gate as agate
            from approval import gateway_wait as gw
            if actx._is_gateway_approval_context():
                session_key = actx.get_current_session_key()
                notify_cb = agate._gateway_notify_cb(session_key)
                if notify_cb is None:
                    return "cancel", ""
                data = {"command": message, "description": description,
                        "pattern_key": "openshell_network",
                        "pattern_keys": ["openshell_network"],
                        "kind": "network", "choices": ["once", "deny"],
                        "allow_session": False, "allow_permanent": False, **network}
                decision = gw._await_gateway_decision(session_key, notify_cb, data,
                                                      surface=surface)
                if decision.get("notify_failed") or not decision.get("resolved") \
                        or decision.get("cancelled"):
                    return "cancel", ""
                choice = decision.get("choice")
                return ("accept" if choice in ("once", "session", "always") else "decline",
                        str(decision.get("reason") or "").strip())
        except ImportError:
            pass
        except Exception as exc:
            logger.warning("openshell: network card failed, falling back: %s", exc)
    try:
        from approval.prompt import request_elicitation_consent
    except ImportError:
        from tools.approval_prompt import request_elicitation_consent
    return request_elicitation_consent(message, description, title=title, surface=surface), ""


# ── the tool ────────────────────────────────────────────────────────────────────────────

def _card(rule: dict, prover: str, advice: dict | None) -> dict:
    target = f"{rule['method']} {rule['path']} on {rule['host']}" + (
        f":{rule['port']}" if rule["port"] != 443 else "")
    risk = [f"{rule['binary']} only", f"prover: {prover or 'unknown'}"]
    if advice and advice.get("decision"):
        risk.append(f"autopilot says {advice['decision']}: {advice.get('reason', '')}")
    return {"host": rule["host"], "label": target, "risk": " · ".join(risk)[:400]}


def _chunk_status(runner, name: str, chunk: str) -> str:
    if runner is None:
        return ""
    try:
        chunks = runner.fleet.rules(name).get("chunks") or []
    except Exception:
        return ""
    return next((c.get("status") or "" for c in chunks if c["chunk_id"] == chunk), "")


def _handler(args: dict, task_id: str | None = None, **_: Any) -> str:
    rule, problem = _validate(args or {})
    if rule is None:
        return _fail(problem)
    env, problem = session_env(task_id)
    if env is None:
        return _fail(problem)
    name = env.sandbox
    adv = Advisor(name, getattr(env, "exe", "") or "", getattr(env, "gateway", "") or "")

    op = l7_rule(rule["rule_name"], rule["host"], rule["port"],
                 [(rule["method"], rule["path"])], [rule["binary"]])
    try:
        chunk = adv.propose([op], rule["intent"])[0]
    except Exception as exc:
        return _fail(f"could not submit the proposal: {exc}")
    prover = adv.proposal(chunk).get("validation_result") or ""

    def approved(by: str, reason: str = "") -> str:
        reloaded = adv.wait_loaded(chunk, 45)
        return json.dumps({"status": "approved", "approved_by": by, "chunk_id": chunk,
                           "sandbox": name, "rule": rule["rule_name"], "reason": reason,
                           "policy_reloaded": reloaded,
                           "next": "retry the blocked command; the rule is live now" if reloaded
                                   else "approved, but the sandbox has not confirmed the "
                                        "reload; retry once"})

    def rejected(by: str, reason: str) -> str:
        return json.dumps({"status": "rejected", "rejected_by": by, "chunk_id": chunk,
                           "rule": rule["rule_name"], "reason": reason,
                           "note": "Do not resubmit the same rule. Narrow it (method, path) "
                                   "if the reason allows, or report the blocker."})

    # 1. autopilot
    advice = None
    runner = runner_for(env)
    if runner is not None:
        item = {"kind": "network", "id": chunk, "sandbox": name, "rule": rule["rule_name"],
                "binaries": [rule["binary"]], "prover": prover, "rationale": rule["intent"],
                "source": "agent", "hits_count": 0,
                "endpoints": [{"host": rule["host"], "port": rule["port"], "layer": "L7",
                               "allows": [{"method": rule["method"], "path": rule["path"]}]}]}
        advice = runner.run_one({"name": name, "key": getattr(env, "_key", ""),
                                 "session_hint": current_session_key()}, item)
        if advice and advice.get("applied"):
            if advice["decision"] == "approve":
                return approved("autopilot", advice.get("reason", ""))
            return rejected("autopilot", advice.get("reason", ""))

    # 2. the operator
    if not can_ask():
        logger.info("sandbox-policy: proposal %s left pending (no one can answer)", chunk)
        return json.dumps({
            "status": "pending", "chunk_id": chunk, "sandbox": name, "rule": rule["rule_name"],
            "prover": prover, "autopilot": advice,
            "note": "No operator can answer in this session. The rule is queued in the "
                    "sandbox's request list; retry the command after it is approved.",
        })
    message = (f"{rule['binary']} -> {rule['host']}:{rule['port']} "
               f"{rule['method']} {rule['path']} in {name}")
    description = "\n".join([
        f"Task: {rule['intent']}",
        f"Rule: {rule['rule_name']}",
        f"Allows: {rule['method']} {rule['path']} on {rule['host']}:{rule['port']} "
        f"from {rule['binary']} only.",
        f"Prover: {prover or 'unknown'}",
        *([f"Autopilot: {advice['decision']} ({advice.get('risk')}): {advice.get('reason')}"]
          if advice and advice.get("decision") else []),
        "Only this sandbox changes; revoke it from the sandbox sidebar or `openshell rule`.",
    ])
    if runner is not None:
        runner.autopilot.card_open(name, chunk)
    try:
        decision, reason = ask_operator(message=message, description=description,
                                        title="Allow network access in this sandbox?",
                                        network=_card(rule, prover, advice))
    except Exception as exc:
        logger.warning("sandbox-policy: prompt failed: %s", exc)
        decision, reason = "cancel", ""
    finally:
        if runner is not None:
            runner.autopilot.card_closed(name, chunk)

    status = _chunk_status(runner, name, chunk)
    if status == "approved":  # approved from the sidebar while the card was open
        return approved("operator (sidebar)")
    if status == "rejected":
        return rejected("operator (sidebar)", "rejected from the sandbox sidebar")
    if decision == "accept":
        try:
            adv.approve(chunk)
        except Exception as exc:
            return _fail(f"approval failed: {exc}", chunk_id=chunk)
        return approved("operator")
    if decision in ("decline", "reject"):
        why = reason or "Declined by the operator in chat."
        try:
            adv.reject(chunk, why)
        except Exception as exc:
            logger.warning("sandbox-policy: reject failed: %s", exc)
        return rejected("operator", why)
    return json.dumps({"status": "pending", "chunk_id": chunk, "rule": rule["rule_name"],
                       "note": "The prompt was not answered; the rule stays pending in the "
                               "sandbox's request list."})


def register_tools(ctx) -> None:
    ctx.register_tool(name=TOOL, toolset=TOOLSET, schema=SCHEMA, handler=_handler,
                      description="Ask for one narrow sandbox network rule.",
                      emoji="🔐")
