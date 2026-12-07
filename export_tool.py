"""``sandbox_export``: copy a file out of the session's OpenShell sandbox for delivery.

The agent's file tools run inside the sandbox, so anything it produces lives there. Messaging
platforms can fetch a ``MEDIA:/sandbox/...`` path on their own, but the desktop only reads host
paths. This tool downloads one file into the profile's document cache and returns the host path
to put in a ``MEDIA:`` line, which every surface can deliver.

Limits: one regular file, under the sandbox's working directory, ``/sandbox`` or ``/tmp``
(after following links), not on core's credential denylist, and at most
``terminal.openshell_export_max_mb`` (default 50).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
import re
import shutil
import tempfile
import uuid
from pathlib import Path
from typing import Any

from .sessions import OpenShellError
from .transfer import SandboxFiles

logger = logging.getLogger(__name__)

TOOLSET = "sandbox_files"
TOOL = "sandbox_export"
DEFAULT_MAX_MB = 50
EXPORT_PREFIX = "openshell_export_"

SCHEMA = {
    "name": TOOL,
    "description": (
        "Copy a file you made in the sandbox out to the host so it can be sent to the user. "
        "Pass the file's sandbox path. Returns host_path: write `MEDIA:<host_path>` on its own "
        "line in your reply to deliver it (a MEDIA line with the sandbox path does not reach "
        "the desktop). Only regular files under the working directory, /sandbox or /tmp, "
        "up to the size limit."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": {"type": "string",
                     "description": "Path of the file inside the sandbox (absolute, or relative "
                                    "to the current directory)."},
        },
        "required": ["path"],
    },
}


def _fail(message: str) -> str:
    return json.dumps({"status": "error", "error": message})


def _under(path: str, root: str) -> bool:
    root = posixpath.normpath(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


def _terminal_cfg() -> dict:
    try:
        from hermes_cli.config import load_config_readonly
        terminal = (load_config_readonly() or {}).get("terminal")
        return terminal if isinstance(terminal, dict) else {}
    except Exception:
        return {}


def _max_bytes(cfg: dict) -> int:
    try:
        mb = float(cfg.get("openshell_export_max_mb") or DEFAULT_MAX_MB)
    except (TypeError, ValueError):
        mb = DEFAULT_MAX_MB
    return int(max(1.0, mb) * 1024 * 1024)


def _session_env(task_id: str | None):
    try:
        from terminal_backends.lifecycle import ensure_task_env
    except ImportError:
        from tools.terminal_tool_lifecycle import ensure_task_env
    return ensure_task_env(task_id)


# Hermes' own scratch files in the sandbox: session snapshots hold exported variables.
_INTERNAL_RE = re.compile(r"^hermes-(snap|cwd|sync)-")


def _denied(path: str, home: str | None) -> bool:
    """Core's MEDIA credential denylist, applied to the sandbox path (fails closed)."""
    if _INTERNAL_RE.match(posixpath.basename(path)):
        return True
    try:
        from gateway.media_fetch import remote_path_is_denied
        from agent.file_safety import is_project_env_basename
    except ImportError:
        return posixpath.basename(path).startswith(".env")
    return remote_path_is_denied(path, home) or is_project_env_basename(posixpath.basename(path))


def _document_cache() -> Path:
    try:
        from gateway.platforms.base import get_document_cache_dir
        return Path(get_document_cache_dir())
    except Exception:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home()) / "cache" / "documents"


def _safe_name(name: str) -> str:
    return re.sub(r"[^\w.\-]", "_", name).lstrip(".") or "file"


def _handler(args: dict, task_id: str | None = None, **_: Any) -> str:
    raw = str((args or {}).get("path") or "").strip()
    if not raw:
        return _fail("path is required")
    try:
        env = _session_env(task_id)
    except Exception as exc:
        return _fail(f"no session environment: {exc}")
    files: SandboxFiles | None = getattr(env, "files", None)
    sandbox = getattr(env, "sandbox", "")
    if not sandbox or files is None:
        return _fail("this session is not running in an OpenShell sandbox")

    home = getattr(env, "_remote_home", None)
    workdir = getattr(env, "workdir", "/sandbox")
    if raw == "~" or raw.startswith("~/"):
        if not home:
            return _fail("cannot expand ~: the sandbox home is unknown; pass an absolute path")
        raw = posixpath.join(home, raw[2:])
    elif not raw.startswith("/"):
        raw = posixpath.join(getattr(env, "cwd", "") or workdir, raw)

    resolved = files.realpath(posixpath.normpath(raw))
    if not resolved:
        return _fail(f"{raw} does not exist in the sandbox")
    roots = {posixpath.normpath(r) for r in (workdir, "/sandbox", "/tmp") if r}
    if not any(_under(resolved, r) for r in roots):
        return _fail(f"{resolved} is outside the exportable roots ({', '.join(sorted(roots))})")
    if _denied(resolved, home):
        return _fail(f"{resolved} is on the credential denylist and cannot be exported")

    cfg = _terminal_cfg()
    limit = _max_bytes(cfg)
    size = files.file_size(resolved)
    if size is None:
        return _fail(f"{resolved} is missing or not a regular file")
    if size > limit:
        return _fail(f"{resolved} is {size} bytes; the export limit is {limit // (1024 * 1024)} MB "
                     "(terminal.openshell_export_max_mb)")

    cache = _document_cache()
    cache.mkdir(parents=True, exist_ok=True)
    dest = cache / f"{EXPORT_PREFIX}{uuid.uuid4().hex[:12]}_{_safe_name(posixpath.basename(resolved))}"
    try:
        with tempfile.TemporaryDirectory(dir=cache, prefix=".openshell-dl-") as tmp:
            local = files.fetch(resolved, tmp)
            if local.stat().st_size > limit:
                return _fail(f"{resolved} grew past the export limit while copying")
            shutil.move(str(local), dest)
    except OpenShellError as exc:
        return _fail(f"download failed: {exc}")

    try:
        from gateway.platforms.base import validate_media_delivery_path
        deliverable = validate_media_delivery_path(str(dest))
    except Exception:
        deliverable = str(dest)
    if not deliverable:
        dest.unlink(missing_ok=True)
        return _fail(f"{resolved} was copied but the delivery policy refused it; it was removed")

    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    logger.info("sandbox_export: %s:%s -> %s (%d bytes)", sandbox, resolved, dest, size)
    return json.dumps({
        "status": "ok", "sandbox_path": resolved, "host_path": deliverable,
        "bytes": dest.stat().st_size, "sha256": digest,
        "deliver": f"MEDIA:{deliverable}",
        "note": "Put the deliver line on its own line in your reply to send the file.",
    })


def _available() -> bool:
    """Offer the tool only where the terminal backend is openshell."""
    try:
        from terminal_backends.terminal_scope import terminal_env
        return terminal_env("TERMINAL_ENV", "local").strip().lower() == "openshell"
    except Exception:
        return os.getenv("TERMINAL_ENV", "").strip().lower() == "openshell"


def register_tools(ctx) -> None:
    ctx.register_tool(name=TOOL, toolset=TOOLSET, schema=SCHEMA, handler=_handler,
                      check_fn=_available,
                      description="Copy a sandbox file to the host for MEDIA: delivery.",
                      emoji="📤")
