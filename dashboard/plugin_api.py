"""HTTP face of the OpenShell plugin for the desktop's sandbox panes.

Mounted by the Hermes backend at ``/api/plugins/openshell-sandboxes/`` (the name in
``manifest.json``), only while ``openshell`` is in ``plugins.enabled``. The desktop reaches
it through its existing, authenticated connection to this backend (the SSH tunnel for a
remote station), so the OpenShell gateway itself is never exposed.

Fleet (every managed sandbox of this profile)::

    GET  /health
    GET  /sandboxes                                  ?fresh=1
    GET  /sandboxes/{name}/rules                     ?status=pending|approved|rejected
    POST /sandboxes/{name}/rules/{chunk_id}/approve
    POST /sandboxes/{name}/rules/{chunk_id}/reject   {"reason": "..."}
    GET  /sandboxes/{name}/policy                    ?rev=N
    GET  /sandboxes/{name}/logs                      ?lines=300&source=all|sandbox|gateway&since=5m&after=<ts>

Requests (network rules + tool requests, with autopilot verdicts)::

    GET  /attention                                  pending requests across all sandboxes
    GET  /sessions/{session_id}                      the session's sandbox and its requests
    GET  /sandboxes/{name}/requests
    GET  /sandboxes/{name}/denials
    POST /sandboxes/{name}/autopilot                 {"mode": "off|advise|auto"}
    POST /sandboxes/{name}/judge/{item_id}           run the decision model now (advice)
    GET  /tool-requests/{request_id}                 one tool request, script body included
    POST /tool-requests/{request_id}/approve
    POST /tool-requests/{request_id}/reject          {"reason": "..."}
    POST /tool-requests/{request_id}/revoke          {"reason": "..."} (tool_access grants)
    GET  /tools                                      reviewed tool library + image backlog
    POST /tools/{tool_name}/revoke

The loader imports this file on its own, outside the plugin package, so the plugin's
modules are imported through a synthetic package rooted at the plugin directory (which
does not run the plugin's ``__init__``: that would register a second backend provider).
"""
from __future__ import annotations

import importlib
import os
import shutil
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, HTTPException
from fastapi.concurrency import run_in_threadpool

_PKG = "hermes_openshell_sandboxes_view"
_EXE_FALLBACK = "~/.local/bin/openshell"


def _plugin_module(name: str):
    if _PKG not in sys.modules:
        pkg = types.ModuleType(_PKG)
        pkg.__path__ = [str(Path(__file__).resolve().parent.parent)]
        pkg.__package__ = _PKG
        sys.modules[_PKG] = pkg
    return importlib.import_module(f"{_PKG}.{name}")


_sessions = _plugin_module("sessions")
_view = _plugin_module("sandbox_view")
_owner_mod = _plugin_module("owner")
_judge = _plugin_module("judge")
_auto = _plugin_module("autopilot")
_toolreq = _plugin_module("toolreq")

router = APIRouter()


def _terminal_config() -> dict:
    try:
        from hermes_cli.config import load_config_readonly
        terminal = (load_config_readonly() or {}).get("terminal")
    except Exception:
        return {}
    return terminal if isinstance(terminal, dict) else {}


def _setting(key: str, cfg: dict) -> str:
    """Same precedence as the backend: ``OPENSHELL_<KEY>`` env, then ``terminal.openshell_<key>``."""
    env = os.getenv(f"OPENSHELL_{key.upper()}")
    if env and env.strip():
        return env.strip()
    value = cfg.get(f"openshell_{key}")
    return str(value).strip() if value not in (None, "") else ""


def _exe() -> str:
    found = shutil.which("openshell")
    if found:
        return found
    fallback = os.path.expanduser(_EXE_FALLBACK)
    return fallback if os.path.exists(fallback) else ""


def _owner() -> str:
    return _owner_mod.profile_name()


def _home() -> Path:
    from hermes_constants import get_hermes_home
    return Path(get_hermes_home())


# One Fleet / Runner / Sweeper per (exe, gateway, owner, home): keeps caches across requests.
_fleets: dict[tuple, Any] = {}
_runners: dict[tuple, Any] = {}
_sweepers: dict[tuple, Any] = {}
_lock = threading.Lock()


def _key() -> tuple:
    exe = _exe()
    if not exe:
        raise HTTPException(503, "OpenShell CLI not found on the station (PATH or ~/.local/bin/openshell)")
    return (exe, _setting("gateway", _terminal_config()), _owner(), str(_home()))


def _fleet() -> Any:
    key = _key()
    with _lock:
        if key not in _fleets:
            exe, gateway, owner, home = key
            state = Path(home) / "openshell"
            _fleets[key] = _view.Fleet(
                _sessions.OpenShellCLI(exe, gateway), owner,
                state=_sessions.SessionState(state / "sessions.json"),
                audit_path=state / "decisions.jsonl",
            )
        return _fleets[key]


def _runner() -> Any:
    key = _key()
    fleet = _fleet()
    with _lock:
        runner = _runners.get(key)
        if runner is None:
            exe, gateway, owner, home = key
            runner = _auto.build_runner(home=Path(home), exe=exe, gateway=gateway, owner=owner,
                                        cfg=_terminal_config(), fleet=fleet)
            _runners[key] = runner
        else:  # config edits (default mode, reject flag) apply without a restart
            s = _auto.settings_from(_terminal_config())
            runner.autopilot.default_mode = s["default_mode"]
            runner.can_reject = s["can_reject"]
        if key not in _sweepers:
            sweeper = _auto.Sweeper(lambda k=key: _runners[k],
                                    Path(key[3]) / "openshell" / "autopilot.sweep.lock")
            sweeper.start()
            _sweepers[key] = sweeper
    return runner


async def _call(fn, *args, **kwargs):
    """Run a blocking CLI-backed call off the event loop and map its errors to HTTP."""
    try:
        return await run_in_threadpool(fn, *args, **kwargs)
    except HTTPException:
        raise
    except (_view.BadRequest, ValueError) as exc:
        raise HTTPException(400, str(exc)) from None
    except (_view.NotManaged, LookupError) as exc:
        raise HTTPException(404, str(exc)) from None
    except _sessions.OpenShellError as exc:
        raise HTTPException(502, str(exc)) from None
    except TimeoutError as exc:
        raise HTTPException(504, str(exc) or "openshell timed out") from None


# ── fleet ───────────────────────────────────────────────────────────────────────────────

@router.get("/health")
async def health() -> dict:
    cfg = _terminal_config()
    sweeper = _sweepers.get(_key()) if _exe() else None
    return {"ok": bool(_exe()), "exe": _exe(), "gateway": _setting("gateway", cfg) or "(active)",
            "owner": _owner(), "backend": cfg.get("backend"),
            "autopilot": {"default_mode": _auto.settings_from(cfg)["default_mode"],
                          "judge": _auto.describe_judge(_auto.settings_from(cfg)),
                          "sweeper": getattr(sweeper, "last", None)}}


@router.get("/sandboxes")
async def sandboxes(fresh: int = 0) -> dict:
    fleet = _fleet()
    data = await _call(fleet.sandboxes, fresh=bool(fresh))
    runner = _runner()
    for row in data.get("sandboxes") or []:
        row["autopilot"] = runner.autopilot.mode(row["name"])
        row["tool_pending"] = len(runner.tools.for_sandbox(row["name"], status="pending"))
    return {"owner": fleet.owner, **data}


@router.get("/sandboxes/{name}/rules")
async def rules(name: str, status: str = "") -> dict:
    return await _call(_fleet().rules, name, status)


@router.post("/sandboxes/{name}/rules/{chunk_id}/approve")
async def approve(name: str, chunk_id: str) -> dict:
    _attention_cache.clear()
    return await _call(_fleet().approve, name, chunk_id)


@router.post("/sandboxes/{name}/rules/{chunk_id}/reject")
async def reject(name: str, chunk_id: str, body: dict = Body(default_factory=dict)) -> dict:
    _attention_cache.clear()
    reason = body.get("reason") if isinstance(body, dict) else ""
    return await _call(_fleet().reject, name, chunk_id, str(reason or ""))


@router.get("/sandboxes/{name}/policy")
async def policy(name: str, rev: int = 0) -> dict:
    return await _call(_fleet().policy, name, rev)


@router.get("/sandboxes/{name}/logs")
async def logs(name: str, lines: int = 300, source: str = "all", since: str = "",
               after: float | None = None) -> dict:
    return await _call(_fleet().logs, name, lines=lines, source=source, since=since, after=after)


# ── requests ────────────────────────────────────────────────────────────────────────────

def _network_view(name: str, chunk: dict, verdicts: dict) -> dict:
    return {**{k: v for k, v in chunk.items() if k != "raw"}, "kind": "network",
            "id": chunk["chunk_id"], "sandbox": name, "verdict": verdicts.get(chunk["chunk_id"]),
            "summary": _network_summary(chunk)}


def _network_summary(chunk: dict) -> str:
    parts = []
    for ep in chunk.get("endpoints") or []:
        where = f"{ep.get('host')}:{ep.get('port')}"
        allows = ep.get("allows") or []
        parts.append(", ".join(f"{a['method']} {a['path']}" for a in allows) + f" on {where}"
                     if allows else f"any request to {where}")
    binary = (chunk.get("binaries") or [chunk.get("binary") or "?"])[0]
    return f"{'; '.join(parts) or chunk.get('rule')} ({binary.rsplit('/', 1)[-1]})"


def _tool_view(record: dict, verdicts: dict, *, with_content: bool = False) -> dict:
    out = _toolreq.public_view(record, with_content=with_content)
    if record["kind"] == "package":
        out["summary"] = f"{record['manager']} package {record['name']}"
    elif record["kind"] == "tool_access":
        tools = record.get("tools") or []
        if record.get("scope") == "toolset" and len(tools) > 1:
            out["summary"] = f"Hermes toolset {record['name']} ({len(tools)} tools)"
        else:
            out["summary"] = f"Hermes tool {record['name']}"
    else:
        out["summary"] = f"script tool {record['name']} ({record.get('size')} bytes)"
    out["verdict"] = verdicts.get(record["id"])
    return out


def _requests(name: str, *, include_decided: bool = True) -> dict:
    runner = _runner()
    fleet = runner.fleet
    fleet.require(name)
    verdicts = runner.autopilot.verdicts_for(name)
    in_chat = runner.autopilot.in_chat(name)
    chunks = fleet.rules(name).get("chunks") or []
    network = [{**_network_view(name, c, verdicts), "in_chat": c["chunk_id"] in in_chat}
               for c in chunks if include_decided or c.get("status") == "pending"]
    tools = [{**_tool_view(r, verdicts, with_content=r.get("status") == "pending"),
              "in_chat": r["id"] in in_chat}
             for r in runner.tools.for_sandbox(name)
             if include_decided or r.get("status") == "pending"]
    order = {"pending": 0, "approved": 1, "rejected": 2}
    network.sort(key=lambda r: (order.get(r.get("status"), 3), -(r.get("hits_count") or 0)))
    return {"sandbox": name, "autopilot": runner.autopilot.mode(name),
            "network": network, "tools": tools[:50],
            "pending": sum(1 for r in network if r.get("status") == "pending")
                       + sum(1 for r in tools if r.get("status") == "pending")}


_attention_cache: dict[str, tuple[float, dict]] = {}
ATTENTION_TTL = 4.0


def _attention() -> dict:
    cache_key = "|".join(map(str, _key()))
    hit = _attention_cache.get(cache_key)
    if hit and time.monotonic() - hit[0] < ATTENTION_TTL:
        return hit[1]
    runner = _runner()
    fleet = runner.fleet
    rows = fleet.sandboxes().get("sandboxes") or []
    by_name = {r["name"]: r for r in rows}
    home = _home()
    titles: dict[str, dict] = {}

    def ctx(row: dict) -> dict:
        key = row.get("key") or ""
        if key not in titles:
            titles[key] = _auto.session_context(home, key)
        return titles[key]

    items: list[dict] = []
    for row in rows:
        if not row.get("pending"):
            continue
        verdicts = runner.autopilot.verdicts_for(row["name"])
        in_chat = runner.autopilot.in_chat(row["name"])
        try:
            chunks = fleet.rules(row["name"], "pending").get("chunks") or []
        except Exception:
            continue
        for c in chunks:
            items.append({**_network_view(row["name"], c, verdicts),
                          "session_id": ctx(row).get("session_id") or row.get("session_id"),
                          "session_title": ctx(row).get("title") or "",
                          "autopilot": runner.autopilot.mode(row["name"]),
                          "in_chat": c["chunk_id"] in in_chat})
    for record in runner.tools.pending():
        row = by_name.get(record["sandbox"])
        if row is None:
            continue
        verdicts = runner.autopilot.verdicts_for(record["sandbox"])
        items.append({**_tool_view(record, verdicts), "session_id":
                      ctx(row).get("session_id") or row.get("session_id"),
                      "session_title": ctx(row).get("title") or "",
                      "autopilot": runner.autopilot.mode(record["sandbox"]),
                      "in_chat": record["id"] in runner.autopilot.in_chat(record["sandbox"])})
    data = {"items": items, "count": len(items), "at": time.time()}
    _attention_cache[cache_key] = (time.monotonic(), data)
    return data


@router.get("/attention")
async def attention() -> dict:
    return await _call(_attention)


def _session(session_id: str) -> dict:
    runner = _runner()
    row = runner.fleet.for_session(session_id)
    if row is None:
        return {"session_id": session_id, "sandbox": None, "owner": runner.fleet.owner}
    row = {**row, "autopilot": runner.autopilot.mode(row["name"])}
    out = {"session_id": session_id, "sandbox": row, "owner": runner.fleet.owner}
    if row.get("phase") == "Ready":
        out["requests"] = _requests(row["name"])
    return out


@router.get("/sessions/{session_id}")
async def session(session_id: str) -> dict:
    if not session_id or len(session_id) > 200 or "/" in session_id:
        raise HTTPException(400, "invalid session id")
    return await _call(_session, session_id)


@router.get("/sandboxes/{name}/requests")
async def sandbox_requests(name: str, pending_only: int = 0) -> dict:
    return await _call(_requests, name, include_decided=not pending_only)


@router.get("/sandboxes/{name}/denials")
async def denials(name: str, since: str = "30m") -> dict:
    if not since or len(since) > 8:
        raise HTTPException(400, "invalid since")
    return {"denials": await _call(_fleet().denials, name, since=since)}


def _set_mode(name: str, mode: str) -> dict:
    runner = _runner()
    runner.fleet.require(name)
    runner.autopilot.set_mode(name, mode)
    if mode != "off":  # judge what is already waiting, in the background
        threading.Thread(target=lambda: runner.sweep(only=name), daemon=True,
                         name="openshell-autopilot-now").start()
    return {"sandbox": name, "autopilot": mode}


@router.post("/sandboxes/{name}/autopilot")
async def set_autopilot(name: str, body: dict = Body(default_factory=dict)) -> dict:
    mode = str((body or {}).get("mode") or "").strip().lower()
    return await _call(_set_mode, name, mode)


def _judge_now(name: str, item_id: str) -> dict:
    runner = _runner()
    fleet = runner.fleet
    row = fleet.require(name)
    row = {"name": name, "key": (row.get("annotations") or {}).get(_sessions.KEY_ANNOTATION, "")}
    record = runner.tools.get(item_id)
    if record is not None and record.get("sandbox") == name:
        item = _auto.tool_item(record)
    else:
        _view.check_chunk(item_id)
        chunk = next((c for c in fleet.rules(name).get("chunks") or []
                      if c["chunk_id"] == item_id), None)
        if chunk is None:
            raise LookupError(f"no request {item_id} in {name}")
        item = _auto.network_item(name, chunk)
    mode = runner.autopilot.mode(name)
    runner.autopilot.forget(name, item_id)
    verdict = runner.run_one(row, item, mode="advise" if mode == "off" else mode, force=True)
    _attention_cache.clear()
    return {"sandbox": name, "id": item_id, "verdict": verdict}


@router.post("/sandboxes/{name}/judge/{item_id}")
async def judge_now(name: str, item_id: str) -> dict:
    return await _call(_judge_now, name, item_id)


def _tool_request(request_id: str) -> dict:
    runner = _runner()
    record = runner.tools.get(request_id)
    if record is None:
        raise LookupError(f"no tool request {request_id}")
    runner.fleet.require(record["sandbox"])
    return _tool_view(record, runner.autopilot.verdicts_for(record["sandbox"]),
                      with_content=True)


@router.get("/tool-requests/{request_id}")
async def tool_request(request_id: str) -> dict:
    return await _call(_tool_request, request_id)


def _decide_tool(request_id: str, action: str, reason: str) -> dict:
    runner = _runner()
    record = runner.tools.get(request_id)
    if record is None:
        raise LookupError(f"no tool request {request_id}")
    runner.fleet.require(record["sandbox"])
    out = runner.decide_tool(request_id, action, actor="operator", reason=reason)
    _attention_cache.clear()
    return _toolreq.public_view(out)


@router.post("/tool-requests/{request_id}/approve")
async def approve_tool(request_id: str) -> dict:
    return await _call(_decide_tool, request_id, "approve", "")


@router.post("/tool-requests/{request_id}/reject")
async def reject_tool(request_id: str, body: dict = Body(default_factory=dict)) -> dict:
    reason = str((body or {}).get("reason") or "").strip()
    return await _call(_decide_tool, request_id, "reject", reason)


def _revoke_grant(request_id: str, reason: str) -> dict:
    runner = _runner()
    record = runner.tools.get(request_id)
    if record is None:
        raise LookupError(f"no tool request {request_id}")
    runner.fleet.require(record["sandbox"])
    out = runner.tools.revoke_grant(request_id, actor="operator", reason=reason)
    _attention_cache.clear()
    return _toolreq.public_view(out)


@router.post("/tool-requests/{request_id}/revoke")
async def revoke_tool_grant(request_id: str, body: dict = Body(default_factory=dict)) -> dict:
    reason = str((body or {}).get("reason") or "").strip()
    return await _call(_revoke_grant, request_id, reason)


@router.get("/tools")
async def tools() -> dict:
    runner = _runner()
    return {"tools": runner.tools.tools(), "backlog": runner.tools.image_backlog()}


@router.post("/tools/{tool_name}/revoke")
async def revoke_tool(tool_name: str) -> dict:
    return {"revoked": await _call(_runner().tools.revoke, tool_name)}
