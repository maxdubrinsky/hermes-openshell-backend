"""Submitting and approving narrow network rules in one sandbox.

``Advisor`` talks to the sandbox's ``http://policy.local`` (the OpenShell policy advisor)
through ``openshell sandbox exec`` + curl, and approves or rejects chunks with ``openshell
rule``. Used by the in-chat tools (``policy_tool``, ``tool_request_tool``) and by the
desktop backend when an approved package needs its registry. No Hermes imports.
"""
from __future__ import annotations

import json
import re
import subprocess
import time
from typing import Any

from .sessions import OpenShellError

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def rule_name(*parts: str) -> str:
    slug = _SLUG_RE.sub("_", "_".join(p.lower() for p in parts if p)).strip("_")
    return f"agent_{slug}"[:63]


def l7_rule(name: str, host: str, port: int, allows: list[tuple[str, str]],
            binaries: list[str]) -> dict:
    """One ``addRule`` operation: *allows* is ``[(METHOD, path_glob), ...]``."""
    return {"addRule": {"ruleName": name, "rule": {
        "name": name,
        "endpoints": [{
            "host": host, "port": int(port), "protocol": "rest", "enforcement": "enforce",
            "rules": [{"allow": {"method": m, "path": p}} for m, p in allows],
        }],
        "binaries": [{"path": b} for b in binaries],
    }}}


class Advisor:
    """One sandbox, through the CLI (argv only, never a shell string)."""

    def __init__(self, name: str, exe: str, gateway: str = ""):
        self.name = name
        self.exe = exe or "openshell"
        self.gateway = gateway or ""

    def _base(self) -> list[str]:
        return [self.exe] + (["-g", self.gateway] if self.gateway else [])

    def _run(self, argv: list[str], timeout: float) -> str:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                                  stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired as exc:
            raise OpenShellError(f"openshell timed out after {timeout}s") from exc
        if proc.returncode != 0:
            raise OpenShellError((proc.stderr or proc.stdout).strip()[:400] or "openshell failed")
        return proc.stdout

    def exec(self, args: list[str], timeout: float = 60) -> str:
        return self._run(self._base() + ["sandbox", "exec", "-n", self.name, "--no-tty", "--"]
                         + args, timeout)

    def curl_json(self, method: str, url: str, payload: dict | None = None,
                  timeout: float = 60) -> dict:
        args = ["curl", "-sS", "-m", str(max(5, int(timeout - 5))), "-X", method, url]
        if payload is not None:
            args += ["-H", "content-type: application/json", "-d", json.dumps(payload)]
        out = self.exec(args, timeout=timeout)
        try:
            return json.loads(out)
        except ValueError:
            raise OpenShellError(f"policy.local returned non-JSON: {out[:200]}")

    def rule(self, args: list[str], timeout: float = 90) -> str:
        return self._run(self._base() + args, timeout).strip()

    # ── high level ────────────────────────────────────────────────────────────────────

    def which(self, names: list[str]) -> list[str]:
        """Absolute paths (symlinks resolved) of the executables that exist in the sandbox."""
        script = ('for n in "$@"; do p=$(command -v "$n" 2>/dev/null) || continue; '
                  'readlink -f "$p"; echo "$p"; done')
        try:
            out = self.exec(["bash", "-lc", script, "which", *names], timeout=30)
        except OpenShellError:
            return []
        seen: list[str] = []
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("/") and line not in seen:
                seen.append(line)
        return seen

    def propose(self, operations: list[dict], intent: str, *, settle_seconds: float = 30) -> list[str]:
        """Submit a proposal; returns accepted chunk ids or raises with the refusal reasons.

        A sandbox created moments ago may still answer ``feature_disabled``: the advisor
        setting reaches it asynchronously. That answer is retried for *settle_seconds*.
        """
        deadline = time.monotonic() + settle_seconds
        while True:
            submitted = self.curl_json("POST", "http://policy.local/v1/proposals",
                                       {"intent_summary": intent[:300], "operations": operations})
            if submitted.get("error") != "feature_disabled" or time.monotonic() > deadline:
                break
            time.sleep(3)
        if submitted.get("error") == "feature_disabled":
            raise OpenShellError("the policy advisor is disabled in this sandbox "
                                 "(agent_policy_proposals_enabled)")
        ids = list(submitted.get("accepted_chunk_ids") or [])
        if not ids:
            reasons = submitted.get("rejection_reasons") or submitted.get("error") or "refused"
            raise OpenShellError(f"proposal refused: {reasons}")
        return ids

    def proposal(self, chunk_id: str) -> dict:
        try:
            return self.curl_json("GET", f"http://policy.local/v1/proposals/{chunk_id}",
                                  timeout=30)
        except OpenShellError:
            return {}

    def approve(self, chunk_id: str) -> str:
        return self.rule(["rule", "approve", self.name, "--chunk-id", chunk_id])

    def reject(self, chunk_id: str, reason: str) -> str:
        return self.rule(["rule", "reject", self.name, "--chunk-id", chunk_id,
                          "--reason", reason[:500] or "Rejected."])

    def wait_loaded(self, chunk_id: str, timeout: int = 45) -> bool:
        try:
            final = self.curl_json(
                "GET", f"http://policy.local/v1/proposals/{chunk_id}/wait?timeout={timeout}",
                timeout=timeout + 15)
        except OpenShellError:
            return False
        return bool(final.get("policy_reloaded"))

    def grant_registry(self, hosts: list[str], binaries: list[str], intent: str,
                       label: str) -> dict[str, Any]:
        """Propose + approve read-only (GET/HEAD) access to *hosts* for *binaries*."""
        if not binaries:
            raise OpenShellError("none of the package manager's binaries exist in this sandbox")
        ops = [l7_rule(rule_name(label, host), host, 443, [("GET", "/**"), ("HEAD", "/**")],
                       binaries) for host in hosts]
        ids = self.propose(ops, intent)
        approved = []
        for cid in ids:
            self.approve(cid)
            approved.append(cid)
        loaded = all(self.wait_loaded(cid, 30) for cid in approved) if approved else False
        return {"chunk_ids": approved, "hosts": hosts, "binaries": binaries,
                "policy_reloaded": loaded}
