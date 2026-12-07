"""OpenShell sandbox terminal backend for Hermes Agent.

Runs every command through ``openshell sandbox exec``. The sandbox, not Hermes, owns
the isolation: Landlock filesystem rules, seccomp, and the gateway's egress policy
apply to everything the agent does here (terminal, file and code tools).

Two modes, picked by config:

* **fixed** (``terminal.openshell_sandbox: <name>``): every session shares one sandbox
  created out of band. Hermes never creates, stops or deletes it.
* **per-session** (``terminal.openshell_image: <image>``): each Hermes session key gets
  its own sandbox, created from the image on first use and reattached by a
  deterministic name afterwards. Delegated subagents share their parent's sandbox
  (Hermes resolves their key to the parent's). Lifecycle lives in ``sessions.py``.

Per-session keys (all under ``terminal:``)::

    openshell_image: openshell-docs-registry:5000/nhx-unit-tests:latest
    openshell_policy: ~/.hermes/openshell/nhx-dev-policy.yaml
    openshell_workdir: /workspace     # exec --workdir and default cwd (default /sandbox)
    openshell_prefix: hx              # sandbox name prefix
    openshell_idle: keep              # on idle/session cleanup: keep | stop
    openshell_ttl_hours: 48           # auto-delete sandboxes unused this long (0 = never)
    openshell_providers: []           # credential providers to attach
    openshell_env: {}                 # non-secret env for the sandbox
    container_cpu / container_memory  # --cpu / --memory (MB)

``container_persistent: false`` deletes a session's sandbox on cleanup instead.
``OPENSHELL_SANDBOX`` / ``OPENSHELL_GATEWAY`` / ``OPENSHELL_IMAGE`` env vars override.
"""
from __future__ import annotations

import logging
import os
import shutil
import threading
import time
from typing import Any

from agent.terminal_env_provider import TerminalEnvironmentProvider
from hermes_constants import get_hermes_home
from tools.environments.base import BaseEnvironment
from tools.environments.base_output import _popen_bash
from tools.environments.remote_common import bash_argv

from .sessions import OpenShellCLI, SandboxSpec, SessionSandboxes, SessionState

logger = logging.getLogger(__name__)

DEFAULT_CWD = "/sandbox"
DEFAULT_PREFIX = "hx"
DEFAULT_TTL_HOURS = 48.0
PRUNE_EVERY_SECONDS = 1800
TOUCH_EVERY_SECONDS = 600
_EXE_FALLBACK = "~/.local/bin/openshell"


def _terminal_config() -> dict:
    # Hermes' own loader: profile-scope aware, env-expanded, managed overlay applied, and
    # it does not depend on PyYAML (the desktop gateway's Python does not ship it).
    try:
        from hermes_cli.config import load_config_readonly

        cfg = load_config_readonly() or {}
    except Exception as exc:  # a broken config must not take environment creation down
        logger.warning("openshell: could not load config: %s: %s", type(exc).__name__, exc)
        return {}
    terminal = cfg.get("terminal")
    return terminal if isinstance(terminal, dict) else {}


def _setting(key: str, config: dict | None = None) -> str:
    """Env var first, then ``terminal.openshell_<key>``."""
    env = os.getenv(f"OPENSHELL_{key.upper()}")
    if env and env.strip():
        return env.strip()
    cfg = _terminal_config() if config is None else config
    value = cfg.get(f"openshell_{key}")
    return str(value).strip() if value not in (None, "") else ""


def _openshell_exe() -> str:
    found = shutil.which("openshell")
    if found:
        return found
    fallback = os.path.expanduser(_EXE_FALLBACK)
    return fallback if os.path.exists(fallback) else ""


def _owner() -> str:
    # The owner label scopes list/prune/rm and is hashed into sandbox names, so a wrong
    # answer makes two profiles share sandboxes. Hermes moved this helper from tools/ to
    # terminal_backends/; try both and say so loudly if neither resolves.
    try:
        from terminal_backends.config import home_profile_name
    except ImportError:
        try:
            from tools.terminal_tool_config import home_profile_name
        except ImportError:
            logger.warning("openshell: cannot resolve the profile name; using owner 'default'")
            return "default"
    return home_profile_name() or "default"


# One manager per (gateway, owner, prefix): it carries the per-name creation locks.
_managers: dict[tuple[str, str, str], SessionSandboxes] = {}
_managers_lock = threading.Lock()
_last_prune = 0.0


def session_manager(config: dict | None = None, *, gateway: str | None = None) -> SessionSandboxes:
    cfg = _terminal_config() if config is None else config
    exe = _openshell_exe()
    if not exe:
        raise ValueError("OpenShell CLI not found: install openshell or put it on PATH")
    gw = _setting("gateway", cfg) if gateway is None else gateway
    owner = _owner()
    prefix = _setting("prefix", cfg) or DEFAULT_PREFIX
    timeout = float(cfg.get("openshell_ready_timeout") or 300)
    with _managers_lock:
        key = (gw, owner, prefix)
        if key not in _managers:
            _managers[key] = SessionSandboxes(
                cli=OpenShellCLI(exe, gw), owner=owner, prefix=prefix,
                state=SessionState(get_hermes_home() / "openshell" / "sessions.json"),
                ready_timeout=timeout,
            )
        return _managers[key]


def _ttl_seconds(cfg: dict) -> float:
    raw = cfg.get("openshell_ttl_hours", DEFAULT_TTL_HOURS)
    try:
        return max(0.0, float(raw)) * 3600
    except (TypeError, ValueError):
        return DEFAULT_TTL_HOURS * 3600


def _maybe_prune(manager: SessionSandboxes, ttl: float) -> None:
    """Background TTL reap, at most every PRUNE_EVERY_SECONDS per process."""
    global _last_prune
    if ttl <= 0 or time.monotonic() - _last_prune < PRUNE_EVERY_SECONDS:
        return
    _last_prune = time.monotonic()

    def run():
        try:
            gone = manager.prune(ttl)
            if gone:
                logger.info("openshell: pruned %d idle session sandbox(es): %s", len(gone), gone)
        except Exception as exc:
            logger.warning("openshell: prune failed: %s", exc)

    threading.Thread(target=run, name="openshell-prune", daemon=True).start()


def _flag(key: str, config: dict, default: bool) -> bool:
    """Boolean ``terminal.openshell_<key>``; env override accepts true/false/1/0/yes/no."""
    env = os.getenv(f"OPENSHELL_{key.upper()}")
    raw = env if env and env.strip() else config.get(f"openshell_{key}")
    if raw in (None, ""):
        return default
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def _spec(cfg: dict, cc: dict, image: str) -> SandboxSpec:
    cpu = cc.get("container_cpu")
    memory = cc.get("container_memory")
    env = cfg.get("openshell_env") or {}
    providers = cfg.get("openshell_providers") or []
    policy = _setting("policy", cfg)
    approval = (_setting("approval_mode", cfg) or "manual").lower()
    if approval not in ("manual", "auto"):
        logger.warning("openshell: unknown openshell_approval_mode %r, using manual", approval)
        approval = "manual"
    return SandboxSpec(
        image=image,
        policy=os.path.expanduser(policy) if policy else "",
        cpu=str(cpu) if cpu not in (None, "", 0) else "",
        memory=f"{int(float(memory))}Mi" if memory not in (None, "", 0) else "",
        providers=tuple(str(p) for p in providers),
        env=tuple((str(k), str(v)) for k, v in env.items()) if isinstance(env, dict) else (),
        advisor=_flag("policy_advisor", cfg, True),
        approval_mode=approval,
    )


class OpenShellEnvironment(BaseEnvironment):
    """Exec channel into a live OpenShell sandbox."""

    # Instance-level: True only when cleanup() actually stops/deletes the sandbox.
    cleanup_stops_processes = False

    def __init__(self, *, sandbox: str, gateway: str, exe: str, cwd: str, timeout: int,
                 workdir: str = DEFAULT_CWD, manager: SessionSandboxes | None = None,
                 key: str = "", idle_action: str = "keep"):
        super().__init__(cwd=cwd, timeout=timeout)
        self.sandbox = sandbox
        self.gateway = gateway
        self.exe = exe
        self.workdir = workdir
        self._manager = manager
        self._key = key
        self._idle_action = idle_action
        self._last_touch = time.monotonic()
        self.cleanup_stops_processes = manager is not None and idle_action != "keep"
        # Backends own this call (docker/ssh/modal do it in __init__ too): without it no
        # snapshot exists, every command runs under bare `bash -l`, and exports are lost.
        self.init_session()

    def _argv(self, cmd_string: str, login: bool) -> list[str]:
        argv = [self.exe]
        if self.gateway:
            argv += ["-g", self.gateway]
        argv += [
            "sandbox", "exec",
            "-n", self.sandbox,
            "--workdir", self.workdir,
            "--no-tty",
            "--",
            *bash_argv(cmd_string, login),
        ]
        return argv

    def _run_bash(self, cmd_string: str, *, login: bool = False, timeout: int = 120,
                  stdin_data: str | None = None):
        # The base class wraps *cmd_string* with cwd + session-snapshot restore, so the
        # exec channel stays stateless and every call is a fresh process in the sandbox.
        if self._manager is not None and time.monotonic() - self._last_touch > TOUCH_EVERY_SECONDS:
            self._last_touch = time.monotonic()
            try:
                self._manager.touch(self.sandbox, self._key)
            except Exception as exc:  # bookkeeping must never fail a command
                logger.debug("openshell: touch failed: %s", exc)
        return _popen_bash(self._argv(cmd_string, login), stdin_data)

    def cleanup(self, force_remove: bool = False) -> None:
        """Fixed mode: detach only. Per-session: apply the idle action (or delete)."""
        if self._manager is None:
            return None
        action = "delete" if force_remove else self._idle_action
        self._manager.release(self.sandbox, self._key, action)
        return None


class OpenShellProvider(TerminalEnvironmentProvider):
    name = "openshell"
    display_name = "OpenShell sandbox"
    is_remote = True
    is_container = True
    # container_persistent: false -> each session (not session key collapse) gets its own sandbox.
    session_isolated_when_nonpersistent = True

    @property
    def description(self) -> str:
        return ("Run commands in an OpenShell sandbox (shared, or one per session from an "
                "image), so the gateway's policy applies to everything the agent does.")

    @property
    def default_cwd(self) -> str:
        return _setting("workdir") or DEFAULT_CWD

    @property
    def strip_env_keys(self) -> frozenset:
        # No vendor token in the environment: the CLI authenticates from ~/.openshell.
        return frozenset()

    def is_available(self) -> bool:
        # Cheap: PATH lookup only, no gateway call (runs during requirement checks).
        return bool(_openshell_exe())

    def setup_instructions(self) -> str:
        return (
            "Install the OpenShell CLI, then either share one sandbox:\n"
            "  openshell sandbox create --name hermes\n"
            "  hermes config set terminal.openshell_sandbox hermes\n"
            "or give every session its own sandbox from an image:\n"
            "  hermes config set terminal.openshell_image <image-ref>\n"
            "Then: hermes config set terminal.backend openshell"
        )

    def create_environment(self, *, cwd: str, timeout: int, task_id: str = "default",
                           image: Any = None, container_config: dict | None = None,
                           **kwargs):
        cc = container_config or {}
        cfg = _terminal_config()
        exe = _openshell_exe()
        if not exe:
            raise ValueError("OpenShell CLI not found: install openshell or put it on PATH")
        gateway = (cc.get("openshell_gateway") or _setting("gateway", cfg)).strip()
        workdir = _setting("workdir", cfg) or DEFAULT_CWD
        # The sandbox's own paths, not the host's cwd, are the only meaningful start point.
        start = cwd if cwd and cwd.startswith("/") else workdir

        session_image = _setting("image", cfg)
        if session_image:
            manager = session_manager(cfg, gateway=gateway)
            key = str(task_id or "default")
            name = manager.ensure(key, _spec(cfg, cc, session_image))
            idle = (_setting("idle", cfg) or "keep").lower()
            if idle not in ("keep", "stop"):
                logger.warning("openshell: unknown openshell_idle %r, using keep", idle)
                idle = "keep"
            if cc.get("container_persistent") is False:
                idle = "delete"
            _maybe_prune(manager, _ttl_seconds(cfg))
            logger.info("openshell: session %s -> sandbox %s", key, name)
            return OpenShellEnvironment(sandbox=name, gateway=gateway, exe=exe, cwd=start,
                                        timeout=timeout, workdir=workdir, manager=manager,
                                        key=key, idle_action=idle)

        sandbox = (cc.get("openshell_sandbox") or _setting("sandbox", cfg)).strip()
        if not sandbox:
            raise ValueError(
                "terminal.backend is 'openshell' but neither terminal.openshell_image "
                "(one sandbox per session) nor terminal.openshell_sandbox (one shared "
                "sandbox) is set."
            )
        return OpenShellEnvironment(sandbox=sandbox, gateway=gateway, exe=exe,
                                    cwd=start, timeout=timeout, workdir=workdir)


def register(ctx) -> None:
    ctx.register_terminal_environment_provider(OpenShellProvider())
    from .cli import register_cli
    register_cli(ctx)
    # In-chat approval path for network access: the agent asks, the operator answers,
    # the plugin applies the rule (see policy_tool.py).
    from .policy_tool import register_tools
    register_tools(ctx)
