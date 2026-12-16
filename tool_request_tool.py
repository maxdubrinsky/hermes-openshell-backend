"""``sandbox_request_tool`` and ``sandbox_use_tool``: sandbox packages, scripts, and
session-scoped Hermes tool access.

Three request kinds, all routed through the same decision pipeline as network rules
(``policy_tool``): autopilot when enabled, then the operator in chat, with the Sandbox
sidebar as the always-available queue:

* ``package``: a CLI or library the image lacks. Approval opens read-only registry access for
  ``pip``/``uv``/``npm`` in this sandbox and records it in the image backlog.
* ``script``: a script written in the sandbox. Approval copies the sha256-pinned bytes into
  the profile's tool library, synced into every sandbox under ``<sync_base>/tools/``.
* ``tool_access``: session-scoped access to a disabled Hermes tool or toolset (for example
  ``browser``, ``image_gen``, ``tts``, ``project``, or a single tool). Approval grants the
  resolved tools to THIS sandbox only, revocable anytime from the sidebar without editing
  ``config.yaml``. Granted tools are invoked immediately through ``sandbox_use_tool`` with
  zero session restart and zero prompt-cache invalidation.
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
USE_TOOL = "sandbox_use_tool"

# Tools that cannot be brokered: agent-loop internals, Tool Search bridges, this plugin's
# own request tools, and high-privilege / credential-vault / kanban-unblock surfaces.
BLOCKED_BROKER_TOOLS = frozenset({
    "todo_list", "memory", "session_search", "delegate_task", "clarify",
    "tool_search", "tool_describe", "tool_call",
    "sandbox_request_access", "sandbox_request_tool", "sandbox_use_tool", "sandbox_export",
    "kanban_unblock", "browser_vault", "manage_catalog",
})

# Toolsets omitted from the requestable catalog (internal surfaces or this plugin's own).
_HIDDEN_CATALOG_TOOLSETS = frozenset({
    "onboarding", "catalog", "sandbox_network", "sandbox_tools", "sandbox_files",
})

SCHEMA = {
    "name": TOOL,
    "description": (
        "Ask for a tool this sandbox lacks, keep a script you wrote as a reusable tool, or "
        "request session-scoped access to a disabled Hermes tool/toolset. "
        "kind=package: a CLI or library not installed in the sandbox (name, manager, and in "
        "description why the task needs it); for pip/uv/npm approval opens read-only registry "
        "access so you can install under your home, other managers queue for the next image. "
        "kind=script: a script you wrote and tested in this sandbox (path, name, description, "
        "usage); on approval the reviewed copy is kept under <sync_base>/tools/ (list: "
        "<sync_base>/tools/INDEX.md). "
        "kind=tool_access: request session-scoped access to a disabled Hermes tool or toolset "
        "(call sandbox_use_tool(action='available') first to see what exists; pass name and in "
        "description why the task needs it). Approval grants the tool(s) to this sandbox only "
        "(revocable in the sidebar) so you can call them immediately via sandbox_use_tool. "
        "Blocks until decided."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["package", "script", "tool_access"]},
            "name": {"type": "string",
                     "description": "package: package name (jq, pyyaml). script: tool name "
                                    "(lowercase letters, digits, - or _). tool_access: Hermes "
                                    "toolset name (browser, image_gen, tts, project) or exact "
                                    "tool name (image_generate)."},
            "description": {"type": "string",
                            "description": "package/tool_access: why this task needs it. "
                                           "script: what the tool does, for reviewers and future agents."},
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

USE_SCHEMA = {
    "name": USE_TOOL,
    "description": (
        "Discover disabled Hermes tools you can request, inspect schemas of tools granted to "
        "this sandbox, or call a granted Hermes tool. "
        "action=available: list active grants for this sandbox and disabled Hermes toolsets/tools "
        "that can be requested with sandbox_request_tool(kind='tool_access'). "
        "action=describe: return full parameter schemas for granted tool(s). "
        "action=call: invoke one granted Hermes tool (tool + arguments). Only tools with an "
        "active, unrevoked grant for this sandbox can be called."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "action": {"type": "string", "enum": ["available", "describe", "call"]},
            "tool": {"type": "string",
                     "description": "call: exact granted tool name. describe: optional single tool name."},
            "arguments": {"type": "object",
                          "description": "call only: JSON arguments object for the granted tool."},
        },
        "required": ["action"],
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


def _string_set(raw: Any) -> set[str]:
    if isinstance(raw, str):
        return {s.strip() for s in raw.split(",") if s.strip()}
    if isinstance(raw, (list, tuple, set)):
        return {str(s).strip() for s in raw if str(s).strip()}
    return set()


def _blocked_names(cfg: dict) -> set[str]:
    return set(BLOCKED_BROKER_TOOLS) | _string_set(cfg.get("openshell_blocked_tool_requests"))


def _auto_approve_allowlist(cfg: dict) -> set[str]:
    return _string_set(cfg.get("openshell_auto_approve_toolsets"))


def _short_desc(entry: Any) -> str:
    desc = getattr(entry, "description", "") or ""
    if not desc and isinstance(getattr(entry, "schema", None), dict):
        desc = entry.schema.get("description") or ""
    first = " ".join(str(desc).split())
    return first[:180] + ("…" if len(first) > 180 else "")


def _tool_schema_summary(entry: Any) -> dict[str, Any]:
    schema = getattr(entry, "schema", None) or {}
    return {
        "name": entry.name,
        "toolset": getattr(entry, "toolset", ""),
        "description": schema.get("description") or getattr(entry, "description", "") or "",
        "parameters": schema.get("parameters") or {"type": "object", "properties": {}},
    }


def _profile_disabled_and_enabled() -> tuple[set[str], set[str]]:
    """Return ``(disabled_toolsets, enabled_toolsets)`` for this profile's CLI surface."""
    try:
        from hermes_cli.config import load_config_readonly
        from tools.toolsets import _get_platform_tools
        full_cfg = load_config_readonly() or {}
        disabled = _string_set((full_cfg.get("agent") or {}).get("disabled_toolsets"))
        enabled = set(_get_platform_tools(full_cfg, "cli", include_default_mcp_servers=True))
        return disabled, enabled
    except Exception:
        return set(), set()


def _resolve_tool_target(target: str, cfg: dict) -> dict[str, Any]:
    """Resolve a Hermes tool or toolset name against the live registry.

    Returns ``{scope, name, toolset, tools, tool_summaries, auto_approvable}`` or raises
    ``ValueError``.
    """
    from tools.registry import registry

    target = str(target or "").strip()
    if not target:
        raise ValueError("name is required for kind=tool_access")
    blocked = _blocked_names(cfg)
    if target in blocked:
        raise ValueError(f"{target!r} cannot be requested through the sandbox tool broker.")

    allow_auto = _auto_approve_allowlist(cfg)

    # 1. Exact tool name
    entry = registry.get_entry(target)
    if entry is not None:
        if entry.name in blocked or entry.toolset in blocked or entry.toolset in _HIDDEN_CATALOG_TOOLSETS:
            raise ValueError(f"tool {entry.name!r} cannot be requested through the sandbox tool broker.")
        return {
            "scope": "tool",
            "name": entry.name,
            "toolset": entry.toolset,
            "tools": [entry.name],
            "tool_summaries": [{"name": entry.name, "description": _short_desc(entry)}],
            "auto_approvable": entry.name in allow_auto or entry.toolset in allow_auto,
        }

    # 2. Toolset name (direct registry toolset, mcp-<name>, or composite toolset in tools.toolsets)
    if target in _HIDDEN_CATALOG_TOOLSETS:
        raise ValueError(f"toolset {target!r} cannot be requested through the sandbox tool broker.")
    entries_by_name: dict[str, Any] = {}
    try:
        from tools.toolsets import resolve_toolset
        for tname in resolve_toolset(target) or ():
            e = registry.get_entry(tname)
            if e is not None:
                entries_by_name[e.name] = e
    except Exception:
        pass
    for e in registry.get_all_entries():
        if e.toolset in (target, f"mcp-{target}"):
            entries_by_name[e.name] = e

    usable = [
        e for name, e in sorted(entries_by_name.items())
        if name not in blocked and e.toolset not in blocked and e.toolset not in _HIDDEN_CATALOG_TOOLSETS
    ]
    if usable:
        return {
            "scope": "toolset",
            "name": target,
            "toolset": target,
            "tools": [e.name for e in usable],
            "tool_summaries": [{"name": e.name, "description": _short_desc(e)} for e in usable[:30]],
            "auto_approvable": target in allow_auto,
        }

    raise ValueError(
        f"unknown Hermes tool or toolset {target!r}. Call {USE_TOOL}(action='available') to list "
        "disabled toolsets and tools you can request."
    )


def _requestable_catalog(cfg: dict, granted: set[str]) -> list[dict[str, Any]]:
    """Disabled/unenabled Hermes toolsets in the registry that can be requested."""
    from tools.registry import registry

    blocked = _blocked_names(cfg)
    disabled, enabled = _profile_disabled_and_enabled()
    # Map composite toolset names (like 'browser') to their member tool names so they show cleanly.
    composite_members: dict[str, set[str]] = {}
    try:
        from tools.toolsets import resolve_toolset
        for ts in sorted(disabled):
            if ts in _HIDDEN_CATALOG_TOOLSETS or ts in blocked:
                continue
            members = set(resolve_toolset(ts) or ())
            if members:
                composite_members[ts] = members
    except Exception:
        pass

    groups: dict[str, list[Any]] = {}
    claimed_by_composite: set[str] = set()
    for ts, members in composite_members.items():
        for name in sorted(members):
            e = registry.get_entry(name)
            if e is None or e.name in blocked or e.toolset in blocked:
                continue
            groups.setdefault(ts, []).append(e)
            claimed_by_composite.add(e.name)

    for e in sorted(registry.get_all_entries(), key=lambda x: (x.toolset, x.name)):
        if e.name in blocked or e.name in claimed_by_composite:
            continue
        if e.toolset in blocked or e.toolset in _HIDDEN_CATALOG_TOOLSETS:
            continue
        # Only advertise toolsets that are NOT already enabled on this profile's CLI surface.
        ts_clean = e.toolset.removeprefix("mcp-")
        if e.toolset in enabled or ts_clean in enabled:
            continue
        groups.setdefault(e.toolset, []).append(e)

    rows = []
    for ts in sorted(groups):
        entries = groups[ts]
        rows.append({
            "toolset": ts,
            "tools": [
                {"name": e.name, "granted": e.name in granted, "description": _short_desc(e)}
                for e in entries
            ],
        })
    return rows


def _schemas_for(tool_names: list[str]) -> dict[str, Any]:
    from tools.registry import registry

    out: dict[str, Any] = {}
    for name in tool_names:
        entry = registry.get_entry(name)
        if entry is not None:
            out[name] = _tool_schema_summary(entry)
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
    elif record["status"] == "approved" and record["kind"] == "tool_access":
        tools = list(record.get("tools") or [])
        out["scope"] = record.get("scope")
        out["tools"] = tools
        out["schemas"] = _schemas_for(tools)
        out["next"] = (
            f"Granted for this sandbox only (revocable in the sidebar). Call any granted tool "
            f"now with {USE_TOOL}(action='call', tool='<name>', arguments={{...}})."
        )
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
    from . import _terminal_config

    args = args or {}
    kind = str(args.get("kind") or "").strip()
    if kind not in ("package", "script", "tool_access"):
        return _fail("kind must be package, script, or tool_access")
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
    cfg = _terminal_config()
    try:
        if kind == "package":
            record = runner.tools.add_package(
                sandbox=name, session_key=key, name=str(args.get("name") or ""),
                manager=str(args.get("manager") or "other"),
                intent=str(args.get("description") or ""))
        elif kind == "script":
            path = str(args.get("path") or "").strip()
            content = _read_script(adv, path)
            record = runner.tools.add_script(
                sandbox=name, session_key=key, name=str(args.get("name") or ""),
                description=str(args.get("description") or ""), content=content,
                source_path=path, interpreter=str(args.get("interpreter") or ""),
                usage=str(args.get("usage") or ""))
        else:
            resolved = _resolve_tool_target(str(args.get("name") or ""), cfg)
            already = runner.tools.granted_tools(name)
            if all(t in already for t in resolved["tools"]):
                return json.dumps({
                    "status": "approved",
                    "already_granted": True,
                    "kind": "tool_access",
                    "scope": resolved["scope"],
                    "name": resolved["name"],
                    "tools": resolved["tools"],
                    "schemas": _schemas_for(resolved["tools"]),
                    "next": (
                        f"Already granted in this sandbox. Call with "
                        f"{USE_TOOL}(action='call', tool='<name>', arguments={{...}})."
                    ),
                })
            record = runner.tools.add_tool_access(
                sandbox=name, session_key=key, scope=resolved["scope"],
                name=resolved["name"], toolset=resolved["toolset"],
                tools=resolved["tools"], tool_summaries=resolved["tool_summaries"],
                intent=str(args.get("description") or ""),
                auto_approvable=resolved["auto_approvable"],
            )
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
    elif kind == "script":
        preview = "\n".join(record["content"].splitlines()[:40])
        message = f"Keep script '{record['name']}' as a reusable sandbox tool"
        lines = [f"What: {record['description']}",
                 f"Usage: {record.get('usage') or '-'}",
                 f"{record['size']} bytes, sha256 {record['sha256'][:16]}…, "
                 f"from {record['source_path']} ({record['interpreter']})",
                 "Every sandbox of this profile will get this exact copy.",
                 "--- first 40 lines ---", preview]
    else:
        tools = record.get("tools") or []
        message = f"Grant Hermes {record['scope']} '{record['name']}' to {name}"
        lines = [
            f"Why: {record['intent']}",
            f"Tools ({len(tools)}): {', '.join(tools)}",
        ]
        for s in (record.get("tool_summaries") or [])[:6]:
            if s.get("description"):
                lines.append(f"  - {s['name']}: {s['description']}")
        if len(tools) > 6:
            lines.append(f"  … and {len(tools) - 6} more")
        lines.append(
            f"Scope: this sandbox ({name}) only; revocable anytime in the Sandbox sidebar. "
            "Does not change config.yaml."
        )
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


def _use_handler(args: dict, task_id: str | None = None, session_id: str | None = None,
                 **_: Any) -> str:
    from . import _terminal_config

    args = args or {}
    action = str(args.get("action") or "").strip().lower()
    if action not in ("available", "describe", "call"):
        return _fail("action must be available, describe, or call")
    env, problem = session_env(task_id)
    if env is None:
        return _fail(problem)
    runner = runner_for(env)
    if runner is None:
        return _fail("the request store is unavailable in this session")
    sandbox = env.sandbox
    cfg = _terminal_config()
    granted = runner.tools.granted_tools(sandbox)

    if action == "available":
        grants = [
            {"request_id": g["id"], "scope": g.get("scope"), "name": g.get("name"),
             "tools": g.get("tools") or []}
            for g in runner.tools.active_tool_grants(sandbox)
        ]
        return json.dumps({
            "status": "ok",
            "sandbox": sandbox,
            "granted": grants,
            "requestable": _requestable_catalog(cfg, granted),
        })

    if action == "describe":
        tool = str(args.get("tool") or "").strip()
        if tool:
            if tool not in granted:
                return _fail(
                    f"tool {tool!r} is not granted for sandbox {sandbox}. Request it first with "
                    f"{TOOL}(kind='tool_access', name={tool!r}, description='...')."
                )
            return json.dumps({"status": "ok", "schemas": _schemas_for([tool])})
        return json.dumps({"status": "ok", "schemas": _schemas_for(sorted(granted))})

    # action == "call"
    tool = str(args.get("tool") or "").strip()
    if not tool:
        return _fail("tool is required for action='call'")
    blocked = _blocked_names(cfg)
    if tool in blocked:
        return _fail(f"tool {tool!r} cannot be called through the sandbox tool broker.")
    if not runner.tools.is_tool_granted(sandbox, tool):
        return _fail(
            f"tool {tool!r} is not granted for sandbox {sandbox} (or its grant was revoked). "
            f"Request it first with {TOOL}(kind='tool_access', name={tool!r}, description='...')."
        )
    call_args = args.get("arguments")
    if call_args is None:
        call_args = {}
    if not isinstance(call_args, dict):
        return _fail("arguments must be a JSON object")

    from tools.registry import registry
    entry = registry.get_entry(tool)
    if entry is None:
        return _fail(f"tool {tool!r} is not registered in this Hermes process")
    if entry.toolset in blocked or entry.toolset in _HIDDEN_CATALOG_TOOLSETS:
        return _fail(f"tool {tool!r} cannot be called through the sandbox tool broker.")

    from tools.calls import handle_function_call
    result = handle_function_call(
        tool,
        call_args,
        task_id=task_id,
        session_id=session_id,
        enabled_toolsets=None,
        disabled_toolsets=None,
    )
    return result if isinstance(result, str) else json.dumps(result)


def register_tools(ctx) -> None:
    ctx.register_tool(name=TOOL, toolset=TOOLSET, schema=SCHEMA, handler=_handler,
                      description="Ask for a missing package, reusable script, or disabled Hermes tool.",
                      emoji="🧰")
    ctx.register_tool(name=USE_TOOL, toolset=TOOLSET, schema=USE_SCHEMA, handler=_use_handler,
                      description="List requestable Hermes tools or call a session-granted tool.",
                      emoji="🔑")


__all__ = ["register_tools", "public_view", "BLOCKED_BROKER_TOOLS"]
