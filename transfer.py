"""Copy files between the host and an OpenShell sandbox.

No Hermes imports (like ``sessions.py``). Everything goes through the ``openshell`` CLI, argv
only: ``sandbox upload`` / ``sandbox download`` for bytes, ``sandbox exec`` for the small shell
steps around them (unpack, remove, stat, realpath).

Many files go up as one tar: one upload and one exec however many files changed, instead of a
CLI round trip per file.
"""
from __future__ import annotations

import os
import posixpath
import shlex
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path
from typing import Iterable

from .sessions import OpenShellError

UPLOAD_TIMEOUT = 300
EXEC_TIMEOUT = 60


def relative_under(base: str, remote_path: str) -> str:
    """*remote_path* relative to *base*; raises ValueError when it is not strictly inside."""
    base_n = posixpath.normpath(base)
    path_n = posixpath.normpath(remote_path)
    if not posixpath.isabs(base_n) or not posixpath.isabs(path_n):
        raise ValueError(f"paths must be absolute: {base!r}, {remote_path!r}")
    rel = posixpath.relpath(path_n, base_n)
    if rel == "." or rel == ".." or rel.startswith("../"):
        raise ValueError(f"{remote_path!r} is not inside {base!r}")
    return rel


def pack(files: Iterable[tuple[str, str]], base: str, dest: Path) -> int:
    """Write ``(host_path, remote_path)`` pairs into a tar at *dest*, named relative to *base*.

    Only regular files are packed, never followed links or devices. Returns the file count.
    """
    count = 0
    with tarfile.open(dest, "w") as tar:
        for host_path, remote_path in files:
            arcname = relative_under(base, remote_path)
            info = tar.gettarinfo(host_path, arcname=arcname)
            if not info.isreg():
                continue
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o644
            with open(host_path, "rb") as fh:
                tar.addfile(info, fh)
            count += 1
    return count


class SandboxFiles:
    """File operations on one sandbox."""

    def __init__(self, exe: str, sandbox: str, gateway: str = ""):
        self.exe = exe
        self.sandbox = sandbox
        self.gateway = gateway

    def _cli(self, args: list[str], *, timeout: float) -> str:
        argv = [self.exe] + (["-g", self.gateway] if self.gateway else []) + args
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            raise OpenShellError(f"openshell {' '.join(args[:2])} timed out after {timeout}s") from exc
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout).strip()[-400:]
            raise OpenShellError(f"openshell {' '.join(args[:2])} failed: {msg}")
        return proc.stdout

    def exec(self, script: str, *, timeout: float = EXEC_TIMEOUT) -> str:
        return self._cli(["sandbox", "exec", "-n", self.sandbox, "--no-tty", "--",
                          "bash", "-c", script], timeout=timeout)

    def upload(self, local: str, dest: str = "", *, git_ignore: bool = False,
               timeout: float = UPLOAD_TIMEOUT) -> None:
        # git_ignore=False (--no-git-ignore): a temp file or a path inside a git work tree is
        # not silently filtered by that tree's .gitignore. The operator CLI can opt back in.
        args = ["sandbox", "upload"] + ([] if git_ignore else ["--no-git-ignore"])
        args += [self.sandbox, local] + ([dest] if dest else [])
        self._cli(args, timeout=timeout)

    def download(self, remote: str, local_dir: str, *, timeout: float = UPLOAD_TIMEOUT) -> None:
        self._cli(["sandbox", "download", self.sandbox, remote, local_dir], timeout=timeout)

    def push(self, files: list[tuple[str, str]], base: str) -> int:
        """Upload ``(host_path, remote_path)`` pairs under *base* as one tar."""
        if not files:
            return 0
        remote_tar = f"/tmp/hermes-sync-{uuid.uuid4().hex[:12]}.tar"
        with tempfile.TemporaryDirectory(prefix="openshell-push-") as tmp:
            local_tar = Path(tmp) / "push.tar"
            count = pack(files, base, local_tar)
            if not count:
                return 0
            self.upload(str(local_tar), remote_tar)
        b, t = shlex.quote(base), shlex.quote(remote_tar)
        self.exec(f"trap 'rm -f {t}' EXIT; mkdir -p {b} && "
                  f"tar -xf {t} -C {b} --no-same-owner --no-same-permissions")
        return count

    def remove(self, paths: list[str], base: str) -> None:
        """Delete files under *base* (anything outside it is refused, not removed)."""
        safe = [posixpath.join(base, relative_under(base, p)) for p in paths]
        if safe:
            self.exec("rm -f -- " + " ".join(shlex.quote(p) for p in safe))

    def realpath(self, path: str) -> str | None:
        try:
            out = self.exec(f"readlink -f -- {shlex.quote(path)}").strip()
        except OpenShellError:
            return None
        return out if out.startswith("/") else None

    def file_size(self, path: str) -> int | None:
        """Size of a regular file, or None when *path* is not one."""
        try:
            out = self.exec(f"[ -f {shlex.quote(path)} ] && stat -c %s -- {shlex.quote(path)}").strip()
        except OpenShellError:
            return None
        return int(out) if out.isdigit() else None

    def fetch(self, remote: str, local_dir: str) -> Path:
        """Download one file into *local_dir*; returns the local path."""
        os.makedirs(local_dir, exist_ok=True)
        self.download(remote, local_dir + os.sep)
        local = Path(local_dir) / posixpath.basename(remote)
        if not local.is_file():
            raise OpenShellError(f"download of {remote} produced no file")
        return local
