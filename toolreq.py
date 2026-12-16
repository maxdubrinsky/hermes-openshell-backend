"""Tool requests: an agent asks for a package, or asks to keep a script as a reusable tool.

Two kinds, both scoped to the profile's sandboxes and reviewed like network rules:

* ``package``: a CLI or library the image lacks (``jq``, ``pyyaml``, ``prettier``). For
  ``pip``/``uv``/``npm`` an approval grants that one sandbox read-only (GET) access to the
  package registry for the package manager's own binaries, so the agent installs it under
  its home. Every approved package also lands in the image backlog (``image-backlog.json``)
  so it can be baked into the next image. ``apt`` and anything else is backlog only.
* ``script``: a script the agent wrote in its sandbox. The reviewed bytes (pinned by
  sha256) are copied into the profile's tool library on the host
  (``<home>/openshell/tools/<name>/``) and synced into every sandbox of the profile under
  ``<sync_base>/tools/``, with an ``INDEX.md`` the agent reads. Later edits in the
  sandbox do not change the library copy; a new version is a new request.

No Hermes imports; the registry grant is a callable supplied by the caller.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from .store import LockedJSON

KINDS = ("package", "script", "tool_access")
STATUSES = ("pending", "approved", "rejected", "revoked")
MANAGERS = ("pip", "uv", "npm", "apt", "other")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._+-]{0,63}$")
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,40}$")
TOOL_ACCESS_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$")
TOOL_ACCESS_SCOPES = ("tool", "toolset")
INTERPRETERS = ("bash", "sh", "python3", "node")
MAX_SCRIPT_BYTES = 64 * 1024
MAX_REASON = 500

REGISTRY_HOSTS = {
    "pip": ("pypi.org", "files.pythonhosted.org"),
    "uv": ("pypi.org", "files.pythonhosted.org"),
    "npm": ("registry.npmjs.org",),
}
# Executables in the sandbox that talk to the registry for each manager.
MANAGER_BINARIES = {
    "pip": ("pip", "pip3", "python3"),
    "uv": ("uv",),
    "npm": ("npm", "node"),
}
INSTALL_HINTS = {
    "pip": "pip install --user {name}",
    "uv": "uv tool install {name}   (CLI)  or  uv pip install --user {name}",
    "npm": "npm install --prefix ~/.local {name}",
}

GrantFn = Callable[[dict], dict]


def _now() -> float:
    return time.time()


class ToolRequests:
    """Pending/decided tool requests plus the approved-script library and image backlog."""

    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.store = LockedJSON(self.dir / "tool-requests.json")
        self.backlog = LockedJSON(self.dir / "image-backlog.json")
        self.library = self.dir / "tools"

    # ── creation ──────────────────────────────────────────────────────────────────────

    @staticmethod
    def _same(a: dict, b: dict) -> bool:
        if b["kind"] == "script":
            keys = ("kind", "sandbox", "name", "sha256")
        elif b["kind"] == "tool_access":
            keys = ("kind", "sandbox", "scope", "name")
        else:
            keys = ("kind", "sandbox", "name", "manager")
        return all(a.get(k) == b.get(k) for k in keys)

    def _add(self, record: dict) -> dict:
        """Store a new pending request, or return the identical one already pending in that
        sandbox (marked ``duplicate``) so a resubmission does not queue a second card."""
        record = {"id": uuid.uuid4().hex[:12], "status": "pending", "created_at": _now(),
                  **record}
        found: dict = {}

        def add(d: dict) -> None:
            requests = d.setdefault("requests", {})
            for existing in requests.values():
                if existing.get("status") == "pending" and self._same(existing, record):
                    found.update(existing)
                    return
            requests[record["id"]] = record

        self.store.update(add)
        return {**found, "duplicate": True} if found else record

    def add_package(self, *, sandbox: str, session_key: str, name: str, manager: str,
                    intent: str) -> dict:
        name, manager = name.strip().lower(), manager.strip().lower()
        if not NAME_RE.match(name):
            raise ValueError("package name must be a plain package name, e.g. jq or pyyaml")
        if manager not in MANAGERS:
            raise ValueError(f"manager must be one of {', '.join(MANAGERS)}")
        if not intent.strip():
            raise ValueError("intent is required: it is what the reviewer reads")
        return self._add({"kind": "package", "sandbox": sandbox, "session_key": session_key,
                          "name": name, "manager": manager, "intent": intent.strip()[:400],
                          "hosts": list(REGISTRY_HOSTS.get(manager, ()))})

    def add_script(self, *, sandbox: str, session_key: str, name: str, description: str,
                   content: str, source_path: str, interpreter: str = "",
                   usage: str = "") -> dict:
        name = name.strip().lower()
        if not TOOL_NAME_RE.match(name):
            raise ValueError("tool name must be 2-41 chars: lowercase letters, digits, - or _")
        if not description.strip():
            raise ValueError("description is required: it is what the reviewer and agents read")
        data = content.encode("utf-8")
        if len(data) > MAX_SCRIPT_BYTES:
            raise ValueError(f"script is {len(data)} bytes; the limit is {MAX_SCRIPT_BYTES}")
        interpreter = (interpreter or _shebang_interpreter(content) or "bash").strip()
        if interpreter not in INTERPRETERS:
            raise ValueError(f"interpreter must be one of {', '.join(INTERPRETERS)}")
        return self._add({"kind": "script", "sandbox": sandbox, "session_key": session_key,
                          "name": name, "description": description.strip()[:600],
                          "usage": usage.strip()[:600], "interpreter": interpreter,
                          "source_path": source_path, "content": content,
                          "size": len(data), "sha256": hashlib.sha256(data).hexdigest()})

    def add_tool_access(self, *, sandbox: str, session_key: str, scope: str, name: str,
                        tools: list[str], intent: str, toolset: str = "",
                        tool_summaries: list[dict[str, str]] | None = None,
                        auto_approvable: bool = False) -> dict:
        scope = str(scope or "").strip().lower()
        name = str(name or "").strip()
        if scope not in TOOL_ACCESS_SCOPES:
            raise ValueError(f"scope must be one of {', '.join(TOOL_ACCESS_SCOPES)}")
        if not TOOL_ACCESS_NAME_RE.match(name):
            raise ValueError("tool/toolset name must be a plain identifier")
        clean_tools: list[str] = []
        for t in tools or []:
            ts = str(t or "").strip()
            if ts and ts not in clean_tools:
                clean_tools.append(ts)
        if not clean_tools:
            raise ValueError("tools must list at least one concrete tool name")
        if not str(intent or "").strip():
            raise ValueError("intent is required: it is what the reviewer reads")
        summaries = []
        for row in (tool_summaries or [])[:30]:
            if isinstance(row, dict) and row.get("name"):
                summaries.append({
                    "name": str(row["name"]).strip(),
                    "description": str(row.get("description") or "").strip()[:200],
                })
        return self._add({
            "kind": "tool_access",
            "sandbox": sandbox,
            "session_key": session_key,
            "scope": scope,
            "name": name,
            "toolset": str(toolset or "").strip(),
            "tools": clean_tools,
            "tool_summaries": summaries,
            "intent": str(intent).strip()[:400],
            "auto_approvable": bool(auto_approvable),
        })

    # ── reads ─────────────────────────────────────────────────────────────────────────

    def all(self) -> list[dict]:
        rows = list((self.store.read().get("requests") or {}).values())
        rows.sort(key=lambda r: -float(r.get("created_at") or 0))
        return rows

    def get(self, request_id: str) -> dict | None:
        return (self.store.read().get("requests") or {}).get(request_id)

    def for_sandbox(self, sandbox: str, *, status: str = "") -> list[dict]:
        return [r for r in self.all()
                if r.get("sandbox") == sandbox and (not status or r.get("status") == status)]

    def pending(self) -> list[dict]:
        return [r for r in self.all() if r.get("status") == "pending"]

    def active_tool_grants(self, sandbox: str) -> list[dict]:
        """Approved, unrevoked ``tool_access`` grants for *sandbox*."""
        return [r for r in self.for_sandbox(sandbox, status="approved")
                if r.get("kind") == "tool_access"]

    def granted_tools(self, sandbox: str) -> set[str]:
        """Concrete Hermes tool names currently granted to *sandbox*."""
        out: set[str] = set()
        for r in self.active_tool_grants(sandbox):
            out.update(str(t) for t in (r.get("tools") or []) if t)
        return out

    def is_tool_granted(self, sandbox: str, tool_name: str) -> bool:
        return bool(tool_name) and tool_name in self.granted_tools(sandbox)

    def revoke_grant(self, request_id: str, *, actor: str, reason: str = "") -> dict:
        """Revoke an approved ``tool_access`` grant immediately."""
        record = self.get(request_id)
        if record is None:
            raise LookupError(f"no tool request {request_id}")
        if record.get("kind") != "tool_access":
            raise ValueError(f"request {request_id} is a {record.get('kind')!r}, not tool_access")
        if record.get("status") != "approved":
            raise ValueError(f"request {request_id} is {record.get('status')!r}, not approved")
        reason = str(reason or "").strip()[:MAX_REASON]
        updated = {**record, "status": "revoked", "revoked_at": _now(),
                   "revoked_by": actor, "revoke_reason": reason}

        def mutate(d: dict) -> None:
            reqs = d.setdefault("requests", {})
            cur = reqs.get(request_id) or {}
            if cur.get("status") != "approved":
                raise ValueError(f"request {request_id} is {cur.get('status')!r}, not approved")
            reqs[request_id] = updated

        self.store.update(mutate)
        return updated

    # ── decisions ─────────────────────────────────────────────────────────────────────

    def decide(self, request_id: str, action: str, *, actor: str, reason: str = "",
               grant: GrantFn | None = None) -> dict:
        """Approve or reject one pending request and apply its effect.

        Returns the updated record. ``grant`` performs a package's registry grant in its
        sandbox (``{"chunk_ids": [...], ...}``); without one, packages are backlog-only.
        """
        if action not in ("approve", "reject"):
            raise ValueError("action must be approve or reject")
        record = self.get(request_id)
        if record is None:
            raise LookupError(f"no tool request {request_id}")
        if record.get("status") != "pending":
            raise ValueError(f"request {request_id} is already {record.get('status')}")
        reason = str(reason or "").strip()[:MAX_REASON]
        effect: dict[str, Any] = {}
        if action == "approve":
            if record["kind"] == "script":
                effect = self._install_script(record)
            elif record["kind"] == "tool_access":
                effect = {"granted_tools": list(record.get("tools") or []),
                          "scope": record.get("scope"), "name": record.get("name")}
            else:
                effect = self._approve_package(record, grant)
        updated = {**record, "status": "approved" if action == "approve" else "rejected",
                   "decided_at": _now(), "decided_by": actor, "reason": reason,
                   "effect": effect}

        def mutate(d: dict) -> None:
            reqs = d.setdefault("requests", {})
            cur = reqs.get(request_id) or {}
            if cur.get("status") != "pending":
                raise ValueError(f"request {request_id} is already {cur.get('status')}")
            reqs[request_id] = updated
        self.store.update(mutate)
        return updated

    def _approve_package(self, record: dict, grant: GrantFn | None) -> dict:
        name, manager = record["name"], record["manager"]
        effect: dict[str, Any] = {"backlog": True}

        def add(d: dict) -> None:
            key = f"{manager}:{name}"
            entry = d.setdefault("packages", {}).setdefault(
                key, {"name": name, "manager": manager, "count": 0, "sandboxes": []})
            entry["count"] += 1
            entry["last_requested"] = _now()
            if record["sandbox"] not in entry["sandboxes"]:
                entry["sandboxes"] = (entry["sandboxes"] + [record["sandbox"]])[-20:]
        self.backlog.update(add)
        if manager in REGISTRY_HOSTS and grant is not None:
            try:
                effect.update(grant(record))
                effect["install_hint"] = INSTALL_HINTS[manager].format(name=name)
            except Exception as exc:  # approved anyway: it is in the backlog
                effect["grant_error"] = str(exc)[:300]
        else:
            effect["note"] = ("Not installable at runtime; added to the image backlog for the "
                              "next image build.")
        return effect

    # ── script library ────────────────────────────────────────────────────────────────

    def _install_script(self, record: dict) -> dict:
        name = record["name"]
        data = record["content"].encode("utf-8")
        if hashlib.sha256(data).hexdigest() != record["sha256"]:
            raise ValueError("script content does not match its recorded sha256")
        tool_dir = self.library / name
        staging = self.library / f".{name}.{uuid.uuid4().hex[:6]}"
        staging.mkdir(parents=True)
        script = staging / name
        script.write_bytes(data)
        os.chmod(script, 0o755)
        meta = {k: record.get(k) for k in ("name", "description", "usage", "interpreter",
                                          "sha256", "size", "sandbox", "source_path")}
        meta.update(request_id=record["id"], approved_at=_now())
        (staging / "tool.json").write_text(json.dumps(meta, indent=1, sort_keys=True))
        if tool_dir.exists():
            shutil.rmtree(tool_dir)
        os.replace(staging, tool_dir)
        return {"installed": name, "sha256": record["sha256"]}

    def tools(self) -> list[dict]:
        """Approved library tools (``tool.json`` of each)."""
        out = []
        if not self.library.is_dir():
            return out
        for meta_path in sorted(self.library.glob("*/tool.json")):
            try:
                meta = json.loads(meta_path.read_text())
            except (OSError, ValueError):
                continue
            if (meta_path.parent / meta.get("name", "")).is_file():
                out.append(meta)
        return out

    def revoke(self, name: str) -> bool:
        if not TOOL_NAME_RE.match(name or ""):
            raise ValueError("invalid tool name")
        tool_dir = self.library / name
        if not tool_dir.is_dir():
            return False
        shutil.rmtree(tool_dir)
        return True

    def index_markdown(self, base: str) -> str:
        lines = ["# Sandbox tool library", "",
                 "Reviewed scripts kept for every sandbox of this profile. Run them by path;",
                 "they are read-only copies, so to change one, edit your own copy and ask",
                 "for a new version with sandbox_request_tool (kind=script).", ""]
        tools = self.tools()
        if not tools:
            lines.append("(no tools yet)")
        for meta in tools:
            path = f"{base.rstrip('/')}/tools/{meta['name']}/{meta['name']}"
            lines += [f"## {meta['name']}", "", meta.get("description") or "", "",
                      f"Run: `{meta.get('interpreter') or 'bash'} {path}`"]
            if meta.get("usage"):
                lines += ["", f"Usage: {meta['usage']}"]
            lines.append("")
        return "\n".join(lines) + "\n"

    def sync_entries(self, base: str) -> list[tuple[str, str]]:
        """``(host_path, sandbox_path)`` for every library file plus a fresh INDEX.md."""
        base = base.rstrip("/")
        entries: list[tuple[str, str]] = []
        for meta in self.tools():
            name = meta["name"]
            for fname in (name, "tool.json"):
                host = self.library / name / fname
                if host.is_file():
                    entries.append((str(host), f"{base}/tools/{name}/{fname}"))
        index = self.library / "INDEX.md"
        text = self.index_markdown(base)
        try:
            if not index.is_file() or index.read_text() != text:
                index.parent.mkdir(parents=True, exist_ok=True)
                index.write_text(text)
            entries.append((str(index), f"{base}/tools/INDEX.md"))
        except OSError:
            pass
        return entries

    def image_backlog(self) -> list[dict]:
        rows = list((self.backlog.read().get("packages") or {}).values())
        rows.sort(key=lambda r: (-int(r.get("count") or 0), r.get("name") or ""))
        return rows


def _shebang_interpreter(content: str) -> str:
    first = content.split("\n", 1)[0]
    if not first.startswith("#!"):
        return ""
    for interp in ("python3", "node", "bash", "sh"):
        if re.search(rf"\b{interp}\b", first):
            return interp
    return ""


def public_view(record: dict, *, with_content: bool = False) -> dict:
    """A request as the UI and the agent see it (script body only on request)."""
    out = {k: v for k, v in record.items() if k != "content"}
    if with_content and record.get("kind") == "script":
        out["content"] = record.get("content")
    return out
