"""``sandbox_request_tool``: ask for a missing package, or keep a script as a reusable tool.

The same decision path as network rules (``policy_tool``): the sandbox's decision model
first when autopilot is on, then the operator in chat, with the sandbox sidebar as the
always-available queue. Effects live in ``toolreq.py``: a package approval grants that
sandbox read-only access to its registry (pip/uv/npm) and records it in the image backlog;
a script approval copies the reviewed bytes into the profile's tool library, which every
sandbox of the profile receives under ``<sync_base>/tools/``.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from .grants import Advisor
from .policy_tool import ask_operator, can_ask, current_session_key, runner_for, session_env
from .toolreq import INSTALL_HINTS, MANAGERS, MAX_SCRIPT_BYTES, public_view

logger = logging.getLogger(__name__)

TOOLSET = "sandbox_tools"
TOOL = "sandbox_request_tool"

SCHEMA = {
    "name": TOOL,
    "description": (
        "Ask for a tool this sandbox lacks, or ask to keep a script you wrote as a reusable "
        "tool. kind=package: a CLI or library that is not installed (name, manager, and in "
        "description why the task needs it); for pip/uv/npm an approval opens read-only "
        "access to that package registry so you can install it under your home, other "
        "managers are queued for the next image. kind=script: a script you wrote and tested "
        "in this sandbox (path, name, description, usage); on approval the reviewed copy is "
        "kept for every future sandbox of this profile under <sync_base>/tools/ (list: "
        "<sync_base>/tools/INDEX.md, default /sandbox/.hermes/tools/INDEX.md). Check INDEX.md "
        "before writing a helper that may already exist. Blocks until decided."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["package", "script"]},
            "name": {"type": "string",
                     "description": "package: the package name (jq, pyyaml). script: the tool "
                                    "name, lowercase letters, digits, - or _."},
            "description": {"type": "string",
                            "description": "package: why this task needs it. script: what the "
                                           "tool does, for reviewers and future agents."},
            "manager": {"type": "string", "enum": list(MANAGERS),
                        "description": "package only: how it is installed."},
            "path": {"type": "string",
                     "description": "script only: absolute path of the script in the sandbox."},
            "usage": {"type": "string",
                      "description": "script only: one-line usage, e.g. 'junit-summary <report.xml>'."},
            "interpreter": {"type": "string", "enum": ["bash", "sh", "python3", "node"],
                            "description": "script only: defaults to the shebang, else bash."},
        },
        "required": ["kind", "name", "description"],
    },
}


def _fail(message: str, **extra: Any) -> str:
    return json.dumps({"status": "error", "error": message, **extra})


def _read_script(adv: Advisor, path: str) -> str:
    if not path.startswith("/"):
        raise ValueError("path must be an absolute path in the sandbox")
    script = ('f="$1"; [ -f "$f" ] || { echo "not a file: $f" >&2; exit 2; }; '
              f's=$(stat -c %s -- "$f"); [ "$s" -le {MAX_SCRIPT_BYTES} ] || '
              '{ echo "too large: $s bytes" >&2; exit 3; }; cat -- "$f"')
    out = adv.exec(["bash", "-c", script, "read", path], timeout=30)
    if "\x00" in out:
        raise ValueError("the script is not a text file")
    return out


def _result(record: dict, sync_base: str) -> dict:
    out = {"status": record["status"], "request_id": record["id"], "kind": record["kind"],
           "name": record["name"], "decided_by": record.get("decided_by"),
           "reason": record.get("reason") or ""}
    effect = record.get("effect") or {}
    if record["status"] == "approved" and record["kind"] == "script":
        path = f"{sync_base}/tools/{record['name']}/{record['name']}"
        out["path"] = path
        out["run"] = f"{record.get('interpreter') or 'bash'} {path}"
        out["note"] = ("Kept in the profile's tool library; it appears in this sandbox before "
                       "your next command and in every new sandbox. Index: "
                       f"{sync_base}/tools/INDEX.md")
    elif record["status"] == "approved":
        out["effect"] = effect
        if effect.get("chunk_ids"):
            out["next"] = f"install it now: {effect.get('install_hint')}"
        elif effect.get("grant_error"):
            out["next"] = ("approved, but the registry grant failed; the package is in the "
                           "image backlog")
        else:
            out["next"] = effect.get("note") or "queued for the next image"
    elif record["status"] == "rejected":
        out["note"] = "Do not ask again for the same thing; work around it or report it."
    return out


def _handler(args: dict, task_id: str | None = None, **_: Any) -> str:
    args = args or {}
    kind = str(args.get("kind") or "").strip()
    if kind not in ("package", "script"):
        return _fail("kind must be package or script")
    env, problem = session_env(task_id)
    if env is None:
        return _fail(problem)
    runner = runner_for(env)
    if runner is None:
        return _fail("the request store is unavailable in this session")
    name = env.sandbox
    key = getattr(env, "_key", "") or ""
    sync_base = getattr(env, "_sync_base", None) or "/sandbox/.hermes"
    adv = Advisor(name, getattr(env, "exe", "") or "", getattr(env, "gateway", "") or "")
    try:
        if kind == "package":
            record = runner.tools.add_package(
                sandbox=name, session_key=key, name=str(args.get("name") or ""),
                manager=str(args.get("manager") or "other"),
                intent=str(args.get("description") or ""))
        else:
            path = str(args.get("path") or "").strip()
            content = _read_script(adv, path)
            record = runner.tools.add_script(
                sandbox=name, session_key=key, name=str(args.get("name") or ""),
                description=str(args.get("description") or ""), content=content,
                source_path=path, interpreter=str(args.get("interpreter") or ""),
                usage=str(args.get("usage") or ""))
    except Exception as exc:
        return _fail(str(exc))

    # 1. autopilot
    if record.get("duplicate"):
        return json.dumps({"status": "pending", "request_id": record["id"],
                           "autopilot": runner.autopilot.verdict(name, record["id"]),
                           "note": "This exact request is already waiting for a decision. Do "
                                   "not resubmit it; rewording the description does not change "
                                   "the decision. Continue without it or tell the user."})
    advice = runner.run_one({"name": name, "key": key, "session_hint": current_session_key()},
                            {**record})
    record = runner.tools.get(record["id"]) or record
    if record["status"] != "pending":
        return json.dumps(_result(record, sync_base))

    # 2. the operator
    if not can_ask():
        return json.dumps({"status": "pending", "request_id": record["id"], "autopilot": advice,
                           "note": "No operator can answer in this session; the request is "
                                   "queued in the sandbox's request list."})
    if kind == "package":
        message = f"Install {record['manager']} package {record['name']} in {name}"
        hint = INSTALL_HINTS.get(record["manager"])
        lines = [f"Why: {record['intent']}",
                 (f"Allow opens GET/HEAD on {', '.join(record['hosts'])} for the package "
                  f"manager in this sandbox only, then: {hint.format(name=record['name'])}"
                  if hint else "Not installable at runtime: Allow adds it to the image backlog.")]
    else:
        preview = "\n".join(record["content"].splitlines()[:40])
        message = f"Keep script '{record['name']}' as a reusable sandbox tool"
        lines = [f"What: {record['description']}",
                 f"Usage: {record.get('usage') or '-'}",
                 f"{record['size']} bytes, sha256 {record['sha256'][:16]}…, "
                 f"from {record['source_path']} ({record['interpreter']})",
                 "Every sandbox of this profile will get this exact copy.",
                 "--- first 40 lines ---", preview]
    if advice and advice.get("decision"):
        lines.append(f"Autopilot: {advice['decision']} ({advice.get('risk')}): "
                     f"{advice.get('reason')}")
    runner.autopilot.card_open(name, record["id"])
    try:
        decision, reason = ask_operator(message=message, description="\n".join(lines),
                                        title="Allow this sandbox tool request?",
                                        surface="sandbox-tools")
    except Exception as exc:
        logger.warning("sandbox-tools: prompt failed: %s", exc)
        decision, reason = "cancel", ""
    finally:
        runner.autopilot.card_closed(name, record["id"])

    current = runner.tools.get(record["id"]) or record
    if current["status"] != "pending":  # decided from the sidebar meanwhile
        return json.dumps(_result(current, sync_base))
    try:
        if decision == "accept":
            current = runner.decide_tool(record["id"], "approve", actor="operator")
        elif decision in ("decline", "reject"):
            current = runner.decide_tool(record["id"], "reject", actor="operator",
                                         reason=reason or "Declined by the operator in chat.")
        else:
            return json.dumps({"status": "pending", "request_id": record["id"],
                               "note": "Not answered; the request stays in the sandbox's "
                                       "request list."})
    except Exception as exc:
        return _fail(f"could not apply the decision: {exc}", request_id=record["id"])
    return json.dumps(_result(current, sync_base))


def register_tools(ctx) -> None:
    ctx.register_tool(name=TOOL, toolset=TOOLSET, schema=SCHEMA, handler=_handler,
                      description="Ask for a missing package or keep a script as a tool.",
                      emoji="🧰")


__all__ = ["register_tools", "public_view"]
