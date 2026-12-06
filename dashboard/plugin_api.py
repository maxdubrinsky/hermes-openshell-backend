"""HTTP face of ``sandbox_view`` for the desktop's OpenShell Sandboxes panel.

Mounted by the Hermes backend at ``/api/plugins/openshell-sandboxes/`` (the name in
``manifest.json``), only while ``openshell`` is in ``plugins.enabled``. The desktop reaches
it through its existing, authenticated connection to this backend (the SSH tunnel for a
remote station), so the OpenShell gateway itself is never exposed.

    GET  /health
    GET  /sandboxes                                  ?fresh=1
    GET  /sandboxes/{name}/rules                     ?status=pending|approved|rejected
    POST /sandboxes/{name}/rules/{chunk_id}/approve
    POST /sandboxes/{name}/rules/{chunk_id}/reject   {"reason": "..."}
    GET  /sandboxes/{name}/policy                    ?rev=N
    GET  /sandboxes/{name}/logs                      ?lines=300&source=all|sandbox|gateway&since=5m&after=<ts>

The loader imports this file on its own, outside the plugin package, so the plugin's
modules are imported through a synthetic package rooted at the plugin directory (which
does not run the plugin's ``__init__``: that would register a second backend provider).
"""
from __future__ import annotations

import importlib
import os
import shutil
import sys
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
    try:
        from tools.terminal_tool_config import home_profile_name
        return home_profile_name() or "default"
    except Exception:
        return "default"


def _home() -> Path:
    from hermes_constants import get_hermes_home
    return Path(get_hermes_home())


# One Fleet per (exe, gateway, owner, home): keeps the short list cache across requests.
_fleets: dict[tuple, Any] = {}


def _fleet() -> Any:
    exe = _exe()
    if not exe:
        raise HTTPException(503, "OpenShell CLI not found on the station (PATH or ~/.local/bin/openshell)")
    cfg = _terminal_config()
    gateway, owner, home = _setting("gateway", cfg), _owner(), _home()
    key = (exe, gateway, owner, str(home))
    if key not in _fleets:
        _fleets[key] = _view.Fleet(
            _sessions.OpenShellCLI(exe, gateway), owner,
            state=_sessions.SessionState(home / "openshell" / "sessions.json"),
            audit_path=home / "openshell" / "decisions.jsonl",
        )
    return _fleets[key]


async def _call(fn, *args, **kwargs):
    """Run a blocking CLI-backed call off the event loop and map its errors to HTTP."""
    try:
        return await run_in_threadpool(fn, *args, **kwargs)
    except _view.BadRequest as exc:
        raise HTTPException(400, str(exc)) from None
    except _view.NotManaged as exc:
        raise HTTPException(404, str(exc)) from None
    except _sessions.OpenShellError as exc:
        raise HTTPException(502, str(exc)) from None
    except TimeoutError as exc:
        raise HTTPException(504, str(exc) or "openshell timed out") from None


@router.get("/health")
async def health() -> dict:
    cfg = _terminal_config()
    return {"ok": bool(_exe()), "exe": _exe(), "gateway": _setting("gateway", cfg) or "(active)",
            "owner": _owner(), "backend": cfg.get("backend")}


@router.get("/sandboxes")
async def sandboxes(fresh: int = 0) -> dict:
    fleet = _fleet()
    data = await _call(fleet.sandboxes, fresh=bool(fresh))
    return {"owner": fleet.owner, **data}


@router.get("/sandboxes/{name}/rules")
async def rules(name: str, status: str = "") -> dict:
    return await _call(_fleet().rules, name, status)


@router.post("/sandboxes/{name}/rules/{chunk_id}/approve")
async def approve(name: str, chunk_id: str) -> dict:
    return await _call(_fleet().approve, name, chunk_id)


@router.post("/sandboxes/{name}/rules/{chunk_id}/reject")
async def reject(name: str, chunk_id: str, body: dict = Body(default_factory=dict)) -> dict:
    reason = body.get("reason") if isinstance(body, dict) else ""
    return await _call(_fleet().reject, name, chunk_id, str(reason or ""))


@router.get("/sandboxes/{name}/policy")
async def policy(name: str, rev: int = 0) -> dict:
    return await _call(_fleet().policy, name, rev)


@router.get("/sandboxes/{name}/logs")
async def logs(name: str, lines: int = 300, source: str = "all", since: str = "",
               after: float | None = None) -> dict:
    return await _call(_fleet().logs, name, lines=lines, source=source, since=since, after=after)
