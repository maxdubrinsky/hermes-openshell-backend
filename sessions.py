"""Per-session OpenShell sandbox lifecycle.

Deliberately free of Hermes imports: it maps an opaque session key to one OpenShell
sandbox, brings it up from an image, and reaps the ones nobody has used for a while.
Hermes' terminal backend (``__init__.py``) is one caller; a future tool service that
provisions sandboxes per session could be another.

Identity
    name  = ``<prefix>-<sha256(owner \\0 key)[:12]>``: deterministic, so a restarted
            process reattaches to the same sandbox instead of leaking a new one.
    labels: ``hermes.managed=true``, ``hermes.owner=<owner>`` (the reaper's selector).
    annotations: ``hermes.task-key`` (the raw key), ``hermes.image``.

Persistence
    The kubernetes driver keeps only the sandbox's own volume (``/sandbox``) across
    stop/start; everything else, including an image's ``/workspace``, resets. So the
    default idle action is to leave the sandbox running, and deletion is left to the
    TTL reaper (``prune``) or an explicit ``delete``.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

MANAGED_LABEL = "hermes.managed"
OWNER_LABEL = "hermes.owner"
KEY_ANNOTATION = "hermes.task-key"
IMAGE_ANNOTATION = "hermes.image"

READY = "Ready"
STOPPED = "Stopped"
# Phases a sandbox does not come back from on its own: replace it.
DEAD_PHASES = frozenset({"Error", "Completed", "Failed"})

_LABEL_VALUE_RE = re.compile(r"[^A-Za-z0-9_.-]")


class OpenShellError(RuntimeError):
    """An ``openshell`` CLI call failed."""


def label_value(value: str) -> str:
    """Coerce *value* into a valid Kubernetes label value (<=63, alnum edges)."""
    cleaned = _LABEL_VALUE_RE.sub("-", value)[:63].strip("-_.")
    return cleaned or "default"


def sandbox_name(prefix: str, owner: str, key: str) -> str:
    digest = hashlib.sha256(f"{owner}\0{key}".encode()).hexdigest()[:12]
    return f"{prefix}-{digest}"


@dataclass(frozen=True)
class SandboxSpec:
    """How to create a fresh per-session sandbox."""

    image: str
    policy: str = ""
    cpu: str = ""
    memory: str = ""
    providers: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    # Policy advisor: lets the agent read /v1/policy/current + /v1/denials and submit
    # network-rule proposals at http://policy.local, and lets the operator approve them
    # with `openshell rule approve` (or an approval surface watching pending rules).
    advisor: bool = True
    approval_mode: str = "manual"  # manual | auto


class OpenShellCLI:
    """Thin, argv-only wrapper over the ``openshell`` CLI (never a shell string)."""

    def __init__(self, exe: str, gateway: str = ""):
        self.exe = exe
        self.gateway = gateway

    def _base(self) -> list[str]:
        argv = [self.exe]
        if self.gateway:
            argv += ["-g", self.gateway]
        return argv

    def run(self, args: list[str], *, timeout: float = 60) -> str:
        argv = self._base() + args
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            raise OpenShellError(f"openshell {' '.join(args[:3])} timed out after {timeout}s") from exc
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip()
            raise OpenShellError(f"openshell {' '.join(args[:3])} failed: {msg}")
        return proc.stdout

    def get(self, name: str) -> dict | None:
        try:
            out = self.run(["sandbox", "get", name, "-o", "json"], timeout=30)
        except OpenShellError as exc:
            if "not found" in str(exc).lower():
                return None
            raise
        return json.loads(out)

    def list(self, selector: str) -> list[dict]:
        sandboxes: list[dict] = []
        token = ""
        while True:
            args = ["sandbox", "list", "--selector", selector, "-o", "json"]
            if token:
                args += ["--page-token", token]
            data = json.loads(self.run(args, timeout=30))
            sandboxes += data.get("sandboxes") or []
            token = data.get("next_page_token") or ""
            if not token:
                return sandboxes

    def create(self, name: str, spec: SandboxSpec, *, labels: dict[str, str],
               annotations: dict[str, str], timeout: float) -> dict:
        args = ["sandbox", "create", "--name", name, "--from", spec.image,
                "--detach", "--no-tty", "--no-auto-providers", "-o", "json"]
        # No --timeout: older CLIs (0.1.5) reject it, and _wait_ready enforces readiness anyway.
        if spec.policy:
            args += ["--policy", spec.policy]
        if spec.cpu:
            args += ["--cpu", spec.cpu]
        if spec.memory:
            args += ["--memory", spec.memory]
        for provider in spec.providers:
            args += ["--provider", provider]
        for key, value in spec.env:
            args += ["--env", f"{key}={value}"]
        for key, value in labels.items():
            args += ["--label", f"{key}={value}"]
        for key, value in annotations.items():
            args += ["--annotation", f"{key}={value}"]
        return json.loads(self.run(args, timeout=timeout + 30))

    def start(self, name: str) -> None:
        self.run(["sandbox", "start", name], timeout=120)

    def settings(self, name: str) -> dict[str, str]:
        """Effective settings of one sandbox as ``key -> value`` (unset keys omitted)."""
        out = self.run(["settings", "get", name], timeout=30)
        settings: dict[str, str] = {}
        for line in out.splitlines():
            line = line.strip()
            if not line or "=" not in line or line.endswith("(unset)"):
                continue
            key, value = line.split("=", 1)
            settings[key.strip()] = value.strip()
        return settings

    def set_setting(self, name: str, key: str, value: str) -> None:
        self.run(["settings", "set", name, "--key", key, "--value", value], timeout=30)

    def stop(self, name: str) -> None:
        self.run(["sandbox", "stop", name], timeout=120)

    def delete(self, name: str) -> None:
        try:
            self.run(["sandbox", "delete", name], timeout=120)
        except OpenShellError as exc:
            if "not found" not in str(exc).lower():
                raise


class SessionState:
    """``last_used`` per sandbox name, shared across processes through a locked JSON file."""

    def __init__(self, path: Path):
        self.path = path

    def _locked(self, mutate):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_suffix(".lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                data = json.loads(self.path.read_text()) if self.path.exists() else {}
            except (OSError, ValueError):
                data = {}
            result = mutate(data)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
            os.replace(tmp, self.path)
            return result

    def touch(self, name: str, key: str) -> None:
        def mutate(data):
            entry = data.setdefault(name, {})
            entry["key"] = key
            entry["last_used"] = time.time()
        self._locked(mutate)

    def forget(self, names: Iterable[str]) -> None:
        names = set(names)
        self._locked(lambda data: [data.pop(n, None) for n in names])

    def snapshot(self) -> dict[str, dict]:
        return self._locked(lambda data: json.loads(json.dumps(data)))


@dataclass
class SessionSandboxes:
    """Ensure/stop/delete/prune the per-session sandboxes of one *owner* (profile)."""

    cli: OpenShellCLI
    owner: str
    prefix: str
    state: SessionState
    ready_timeout: float = 300
    _locks: dict[str, threading.Lock] = field(default_factory=dict)
    _locks_guard: threading.Lock = field(default_factory=threading.Lock)
    _in_use: set[str] = field(default_factory=set)
    _configured: set[str] = field(default_factory=set)

    @property
    def selector(self) -> str:
        return f"{MANAGED_LABEL}=true,{OWNER_LABEL}={label_value(self.owner)}"

    def name_for(self, key: str) -> str:
        return sandbox_name(self.prefix, self.owner, key)

    def _lock(self, name: str) -> threading.Lock:
        with self._locks_guard:
            return self._locks.setdefault(name, threading.Lock())

    def ensure(self, key: str, spec: SandboxSpec) -> str:
        """Return the name of a Ready sandbox for *key*, creating or restarting it."""
        name = self.name_for(key)
        with self._lock(name):
            info = self.cli.get(name)
            phase = (info or {}).get("phase")
            if info is not None and phase in DEAD_PHASES:
                logger.warning("openshell sandbox %s is %s; replacing it", name, phase)
                self.cli.delete(name)
                self._wait_gone(name)
                info = None
            if info is None:
                self._create(name, key, spec)
            elif phase == STOPPED:
                logger.info("starting stopped openshell sandbox %s", name)
                self.cli.start(name)
            else:
                image = (info.get("annotations") or {}).get(IMAGE_ANNOTATION)
                if image and image != spec.image:
                    logger.warning("openshell sandbox %s runs %s, config now names %s; keeping the "
                                   "existing sandbox (delete it to pick up the new image)",
                                   name, image, spec.image)
            self._wait_ready(name)
            self.apply_settings(name, spec)
            self._in_use.add(name)
            self.state.touch(name, key)
            return name

    def apply_settings(self, name: str, spec: SandboxSpec) -> None:
        """Turn the policy advisor on for *name* (once per process per sandbox).

        The advisor is what gives the agent ``http://policy.local``: read the effective
        policy, read recent denials, submit a network-rule proposal, wait for the verdict.
        It is a sandbox *setting*, not a policy field, so it has to be applied after the
        sandbox is Ready (and again after a replace/start). Failure is not fatal: a
        sandbox without the advisor still runs, the agent just gets ``feature_disabled``.
        """
        if name in self._configured:
            return
        wanted = {"agent_policy_proposals_enabled": "true" if spec.advisor else "false"}
        if spec.advisor:
            wanted["proposal_approval_mode"] = (spec.approval_mode or "manual").lower()
        try:
            current = self.cli.settings(name)
        except OpenShellError as exc:
            logger.warning("openshell: cannot read settings of %s: %s", name, exc)
            return
        try:
            for key, value in wanted.items():
                if current.get(key) == value:
                    continue
                self.cli.set_setting(name, key, value)
                logger.info("openshell: %s %s=%s", name, key, value)
        except OpenShellError as exc:
            # A gateway-global value wins over the sandbox and cannot be overridden here.
            logger.warning("openshell: could not set policy advisor on %s: %s", name, exc)
            return
        self._configured.add(name)

    def _create(self, name: str, key: str, spec: SandboxSpec) -> None:
        logger.info("creating openshell sandbox %s for %s from %s", name, key, spec.image)
        labels = {MANAGED_LABEL: "true", OWNER_LABEL: label_value(self.owner)}
        annotations = {KEY_ANNOTATION: key, IMAGE_ANNOTATION: spec.image}
        try:
            self.cli.create(name, spec, labels=labels, annotations=annotations,
                            timeout=self.ready_timeout)
        except OpenShellError as exc:
            # Another process won the race for the same deterministic name.
            if "exist" not in str(exc).lower():
                raise

    def _wait_ready(self, name: str) -> None:
        deadline = time.monotonic() + self.ready_timeout
        phase = None
        while time.monotonic() < deadline:
            info = self.cli.get(name)
            phase = (info or {}).get("phase")
            if phase == READY:
                return
            if phase in DEAD_PHASES:
                raise OpenShellError(f"sandbox {name} went {phase} while starting")
            time.sleep(2)
        raise OpenShellError(f"sandbox {name} not Ready after {self.ready_timeout:.0f}s (phase={phase})")

    def _wait_gone(self, name: str, timeout: float = 120) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.cli.get(name) is not None:
            time.sleep(2)

    def touch(self, name: str, key: str) -> None:
        self.state.touch(name, key)

    def release(self, name: str, key: str, action: str) -> None:
        """Called when the caller lets go of *name*: ``keep`` | ``stop`` | ``delete``."""
        self._in_use.discard(name)
        if action == "delete":
            self.cli.delete(name)
            self.state.forget([name])
            return
        self.state.touch(name, key)
        if action == "stop":
            self.cli.stop(name)

    def list(self) -> list[dict[str, Any]]:
        """Managed sandboxes of this owner joined with local ``last_used``."""
        state = self.state.snapshot()
        rows = []
        for sb in self.cli.list(self.selector):
            name = sb.get("name", "")
            entry = state.get(name, {})
            rows.append({
                "name": name,
                "phase": sb.get("phase"),
                "key": (sb.get("annotations") or {}).get(KEY_ANNOTATION) or entry.get("key"),
                "image": (sb.get("annotations") or {}).get(IMAGE_ANNOTATION),
                "created_at": sb.get("created_at"),
                "last_used": entry.get("last_used"),
                "in_use_here": name in self._in_use,
            })
        return rows

    def prune(self, ttl_seconds: float, *, dry_run: bool = False) -> list[str]:
        """Delete managed sandboxes unused for *ttl_seconds* (never ones in use in this process)."""
        now = time.time()
        doomed = []
        rows = self.list()
        live = {row["name"] for row in rows}
        for row in rows:
            if row["in_use_here"]:
                continue
            last = row["last_used"] or _parse_created(row["created_at"])
            if last is None or now - last >= ttl_seconds:
                doomed.append(row["name"])
        if not dry_run:
            for name in doomed:
                try:
                    self.cli.delete(name)
                except OpenShellError as exc:
                    logger.warning("prune: could not delete %s: %s", name, exc)
            # Also drop bookkeeping for sandboxes deleted out of band.
            stale = [n for n in self.state.snapshot() if n not in live]
            self.state.forget([*doomed, *stale])
        return doomed


def _parse_created(value: Any) -> float | None:
    if not value:
        return None
    try:
        import calendar
        return float(calendar.timegm(time.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S")))
    except ValueError:
        return None
