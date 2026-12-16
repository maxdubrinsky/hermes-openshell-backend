"""Kanban safety gate for sandboxed sessions (``pre_tool_call`` hook).

A sandboxed profile can have the built-in ``kanban`` toolset enabled so agents can schedule
work outside the sandbox (for example on ``host``). Because creating a ready card assigned to
an unsandboxed profile triggers host execution on the next dispatcher tick, this gate:

* **Blocks ``kanban_unblock``** unconditionally: a sandboxed agent must never unblock a card.
* **Gates ``kanban_create``** behind the human-approval gate (``{"action": "approve", ...}``)
  with a per-task ``rule_key`` (assignee + title/body digest), so approving one task never
  silently allows future tasks. When the assignee is not a known profile on this machine, it
  blocks early with the real profile list so the agent can correct itself before prompting.

Disable with ``terminal.openshell_kanban_gate: false`` (or ``OPENSHELL_KANBAN_GATE=0``).
Pure gating logic lives in :func:`check_kanban_call` (no Hermes imports).
"""
from __future__ import annotations

import hashlib
import logging
from typing import Any

logger = logging.getLogger(__name__)

_GATED_TOOLS = frozenset({"kanban_create", "kanban_unblock"})
_MAX_BODY_PREVIEW = 1200


def _clip(text: Any, limit: int) -> str:
    s = str(text or "").strip()
    if len(s) <= limit:
        return s
    return s[:limit] + "\n..."


def check_kanban_call(
    tool_name: str,
    args: dict[str, Any] | None = None,
    *,
    known_profiles: list[str] | None = None,
) -> dict[str, Any] | None:
    """Return a ``pre_tool_call`` directive for Kanban mutations from a sandboxed session."""
    if tool_name == "kanban_unblock":
        return {
            "action": "block",
            "message": (
                "BLOCKED: sandboxed sessions cannot unblock Kanban tasks. "
                "Ask the operator to review and unblock the card from the Kanban board or host profile."
            ),
        }
    if tool_name != "kanban_create":
        return None

    a = args or {}
    assignee = str(a.get("assignee") or "").strip()
    title = str(a.get("title") or "").strip()
    body = str(a.get("body") or "").strip()

    if assignee and known_profiles:
        profiles = sorted({str(p).strip() for p in known_profiles if str(p).strip()})
        if profiles and assignee not in profiles:
            hint = " Use 'host' for unsandboxed host work." if "host" in profiles else ""
            return {
                "action": "block",
                "message": (
                    f"BLOCKED: unknown Kanban assignee {assignee!r}. "
                    f"Available profiles on this host: {', '.join(profiles)}.{hint}"
                ),
            }

    digest = hashlib.sha256(f"{assignee}\n{title}\n{body}".encode("utf-8")).hexdigest()[:12]
    rule_key = f"openshell:kanban_create:{assignee or 'unknown'}:{digest}"

    status = "triage" if a.get("triage") else str(a.get("initial_status") or "running")
    lines = [
        f"kanban_create: schedule task for profile '{assignee or '?'}' (initial_status={status})",
        f"title: {title or '(untitled)'}",
    ]
    meta: list[str] = []
    if a.get("workspace_kind") or a.get("workspace_path"):
        ws = str(a.get("workspace_kind") or "scratch")
        if a.get("workspace_path"):
            ws += f":{a['workspace_path']}"
        meta.append(f"workspace={ws}")
    if a.get("project") or a.get("project_id"):
        meta.append(f"project={a.get('project') or a.get('project_id')}")
    if a.get("skills"):
        skills = a["skills"] if isinstance(a["skills"], list) else [a["skills"]]
        meta.append(f"skills={','.join(str(s) for s in skills)}")
    if a.get("model"):
        meta.append(f"model={a['model']}")
    if a.get("priority") not in (None, 0):
        meta.append(f"priority={a['priority']}")
    if a.get("parents"):
        parents = a["parents"] if isinstance(a["parents"], list) else [a["parents"]]
        meta.append(f"parents={','.join(str(p) for p in parents)}")
    if a.get("max_runtime_seconds"):
        meta.append(f"max_runtime={a['max_runtime_seconds']}s")
    if meta:
        lines.append("options: " + ", ".join(meta))
    if body:
        lines.append("")
        lines.append(_clip(body, _MAX_BODY_PREVIEW))

    return {
        "action": "approve",
        "message": "\n".join(lines),
        "rule_key": rule_key,
    }


def _known_profiles() -> list[str] | None:
    try:
        from hermes_cli.kanban_db import list_profiles_on_disk
        profiles = list_profiles_on_disk()
        return list(profiles) if profiles else None
    except Exception:
        return None


def register_kanban_gate(ctx) -> None:
    """Register the ``pre_tool_call`` hook when this profile uses the OpenShell backend."""
    def on_pre_tool_call(tool_name: str = "", args: dict | None = None, **_: Any):
        if tool_name not in _GATED_TOOLS:
            return None
        from . import _flag, _terminal_config
        cfg = _terminal_config()
        if str(cfg.get("backend") or "").strip().lower() != "openshell":
            return None
        if not _flag("kanban_gate", cfg, True):
            return None
        return check_kanban_call(tool_name, args, known_profiles=_known_profiles())

    ctx.register_hook("pre_tool_call", on_pre_tool_call)
