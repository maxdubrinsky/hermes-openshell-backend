"""A small JSON file shared across processes under an ``fcntl`` lock.

The desktop backend, the agent's tool handlers and the CLI all run in different processes
and touch the same request, verdict and autopilot records, so every read-modify-write goes
through one exclusive lock and an atomic replace. No Hermes imports.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
from typing import Any, Callable


class LockedJSON:
    def __init__(self, path: Path):
        self.path = Path(path)

    def update(self, mutate: Callable[[dict], Any]) -> Any:
        """Run *mutate(data)* under the lock and write *data* back. Returns its result."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_suffix(self.path.suffix + ".lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = self._load()
            result = mutate(data)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(data, indent=1, sort_keys=True))
            os.replace(tmp, self.path)
            return result

    def read(self) -> dict:
        """A snapshot (no lock needed: writers replace the file atomically)."""
        return self._load()

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}
