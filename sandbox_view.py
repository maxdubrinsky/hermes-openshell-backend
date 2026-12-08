"""Operator view over this profile's OpenShell sandboxes: list, network-rule drafts,
approve/reject, effective policy + revisions, and gateway logs.

Free of Hermes and FastAPI imports (like ``sessions.py``), so it is unit-testable on its
own; ``dashboard/plugin_api.py`` is the HTTP face the desktop plugin calls.

Everything goes through the ``openshell`` CLI, argv only. ``rule get`` and ``logs`` have no
JSON output, so their text is parsed here; anything the parser does not recognise is kept
in ``raw`` so the UI can still show it.

Only sandboxes this profile manages (labels ``hermes.managed=true``,
``hermes.owner=<owner>``) are addressable: a name outside that set is refused before any
call that reads or changes it.
"""
from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .sessions import (IMAGE_ANNOTATION, KEY_ANNOTATION, MANAGED_LABEL, OWNER_LABEL,
                       OpenShellCLI, OpenShellError, SessionState, label_value)

# Leading alnum on both: argv-only already rules out shell injection, this also rules out
# a value the CLI would read as a flag.
SANDBOX_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
CHUNK_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,63}$")

RULE_STATUSES = ("pending", "approved", "rejected")
LOG_SOURCES = ("all", "sandbox", "gateway")
MAX_LOG_LINES = 2000
MAX_REASON = 500
LIST_TTL_SECONDS = 4.0

_HEADER_RE = re.compile(r"version\s+(\d+)")
_HITS_RE = re.compile(r"^(\d+)\s*(?:\(first seen ([^,]+), last seen ([^)]+)\))?")
_FIELD_RE = re.compile(r"^(?P<key>[A-Za-z][A-Za-z ]{0,30}):\s*(?P<value>.*)$")
_LOG_RE = re.compile(
    r"^\[(?P<ts>\d+(?:\.\d+)?)\]\s+\[(?P<source>[^\]]*)\]\s+\[(?P<level>[^\]]*)\]\s+"
    r"\[(?P<target>[^\]]*)\]\s?(?P<message>.*)$")
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_DECISION_RE = re.compile(r"\b(ALLOWED|DENIED|BLOCKED)\b")


class NotManaged(LookupError):
    """The sandbox is not one of this profile's managed sandboxes."""


class BadRequest(ValueError):
    """A caller-supplied value failed validation."""


# ── parsers (pure) ──────────────────────────────────────────────────────────────────────

def _key(label: str) -> str:
    return label.strip().lower().replace(" ", "_")


def parse_rules(text: str) -> dict[str, Any]:
    """Parse ``openshell rule get <name>`` into ``{version, chunks}``.

    Each chunk carries the known fields (status, rule, binary, confidence, rationale,
    prover, candidate, endpoints, binaries, hits, ...) under snake_case keys, plus
    ``raw``: every line of the block, so an unrecognised field is never lost.
    """
    version = None
    chunks: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    indent = 0  # the Chunk: line's indent; fields at that indent are top-level
    for line in _ANSI_RE.sub("", text).splitlines():
        stripped = line.strip()
        if stripped.startswith("Network Rules"):
            m = _HEADER_RE.search(stripped)
            version = int(m.group(1)) if m else None
            continue
        if stripped.startswith("Chunk:"):
            if cur:
                chunks.append(_finish_chunk(cur))
            cur = {"chunk_id": stripped.split(":", 1)[1].strip(), "raw": []}
            indent = len(line) - len(line.lstrip())
            continue
        if cur is None or not stripped:
            continue
        cur["raw"].append(line.rstrip())
        m = _FIELD_RE.match(stripped)
        if m and len(line) - len(line.lstrip()) == indent:
            key = _key(m.group("key"))
            if key not in ("raw", "chunk_id") and key not in cur:  # nested repeats stay in raw
                cur[key] = m.group("value").strip()
    if cur:
        chunks.append(_finish_chunk(cur))
    return {"version": version, "chunks": chunks}


def _finish_chunk(chunk: dict[str, Any]) -> dict[str, Any]:
    status = str(chunk.get("status", "")).strip().lower()
    chunk["status"] = status or "unknown"
    prover = str(chunk.get("prover", ""))
    chunk["prover"] = prover.removeprefix("prover:").strip()
    chunk["endpoints"] = parse_endpoints(str(chunk.get("endpoints", "")))
    chunk["binaries"] = [b.strip() for b in str(chunk.get("binaries", "")).split(",") if b.strip()]
    if chunk.get("binary") and chunk["binary"] not in chunk["binaries"]:
        chunk["binaries"].insert(0, chunk["binary"])
    hits = _HITS_RE.match(str(chunk.get("hits", "")).strip())
    chunk["hits_count"] = int(hits.group(1)) if hits else 0
    chunk["first_seen"] = (hits.group(2) or "").strip() if hits else ""
    chunk["last_seen"] = (hits.group(3) or "").strip() if hits else ""
    conf = str(chunk.get("confidence", "")).strip().rstrip("%")
    chunk["confidence_pct"] = int(conf) if conf.isdigit() else None
    # Agent proposals (policy.local, our tools) are named agent_*; OpenShell's own drafts
    # from denied connections are "allow_<host>_<port>" (L4, or L7 access=read-only).
    rule = str(chunk.get("rule", ""))
    chunk["source"] = "draft" if rule.startswith("allow_") and not rule.startswith("agent_") \
        else "agent"
    return chunk


_EP_ITEM_RE = re.compile(r"(?P<host>[^\s,\[\]]+):(?P<port>\d+)(?:\s*\[(?P<layer>[^\]]*)\])?")
_ALLOW_RE = re.compile(r"\b(?:allow|deny)\s+(?P<method>[A-Z*]+)\s+(?P<path>\S+)")


def parse_endpoints(text: str) -> list[dict[str, Any]]:
    """``Endpoints:`` of a chunk: ``host:port [L4]`` or ``host:port [L7 rest, allow GET /p]``.

    Commas also separate the L7 parts inside the brackets, so items are found by pattern,
    not by splitting. ``allows`` lists the L7 method/path pairs (empty for L4: any request).
    """
    endpoints: list[dict[str, Any]] = []
    for m in _EP_ITEM_RE.finditer(text):
        layer_text = (m.group("layer") or "").strip()
        allows = [{"method": a.group("method"), "path": a.group("path").rstrip(",;")}
                  for a in _ALLOW_RE.finditer(layer_text) if a.group(0).startswith("allow")]
        access = ""
        acc = re.search(r"\baccess=([a-z-]+)", layer_text)
        if acc:
            access = acc.group(1)
            if access == "read-only" and not allows:  # OpenShell's preset: safe methods only
                allows = [{"method": meth, "path": "/**"} for meth in ("GET", "HEAD", "OPTIONS")]
        endpoints.append({"host": m.group("host"), "port": int(m.group("port")),
                          "layer": layer_text.split(",", 1)[0].split()[0] if layer_text else "",
                          "layer_detail": layer_text, "allows": allows, "access": access})
    if not endpoints and text.strip():
        endpoints.append({"host": text.strip(), "port": None, "layer": "", "layer_detail": "",
                          "allows": [], "access": ""})
    return endpoints


def parse_logs(text: str) -> list[dict[str, Any]]:
    """Parse ``openshell logs`` lines: ``[ts] [source] [LEVEL] [target] message``.

    A line that does not start a record (a wrapped message) is appended to the previous
    record's message; one before any record becomes its own record with no timestamp.
    """
    rows: list[dict[str, Any]] = []
    for line in _ANSI_RE.sub("", text).splitlines():
        if not line.strip():
            continue
        m = _LOG_RE.match(line)
        if m:
            msg = m.group("message")
            decision = _DECISION_RE.search(msg)
            rows.append({
                "ts": float(m.group("ts")),
                "source": m.group("source").strip().lower(),
                "level": m.group("level").strip().upper(),
                "target": m.group("target").strip(),
                "message": msg,
                "decision": decision.group(1) if decision else "",
                "raw": line,
            })
        elif rows:
            rows[-1]["message"] += "\n" + line
            rows[-1]["raw"] += "\n" + line
        else:
            rows.append({"ts": None, "source": "", "level": "", "target": "", "message": line,
                         "decision": "", "raw": line})
    return rows


def parse_policy_text(text: str) -> dict[str, Any]:
    """Split ``openshell policy get <name> --full`` into header fields and the YAML body."""
    head, sep, body = _ANSI_RE.sub("", text).partition("\n---\n")
    if not sep:  # no body (e.g. a revision without --full payload)
        head, body = text, ""
    meta: dict[str, str] = {}
    for line in head.splitlines():
        m = _FIELD_RE.match(line.strip())
        if m:
            meta[_key(m.group("key"))] = m.group("value").strip()
    return {"meta": meta, "yaml": body.strip("\n")}


def session_id_from_key(key: str | None) -> str:
    """The Hermes session id a container key belongs to, or ``""``.

    Keys look like ``session:<id>``, ``profile:<p>:session:<id>`` (desktop) or
    ``[profile:<p>:]session:agent:<profile>:local:dm:<id>`` (gateway/CLI). The session id is
    the last ``:`` segment in every case.
    """
    if not key:
        return ""
    rest = key.split("session:", 1)[1] if "session:" in key else ""
    return rest.rsplit(":", 1)[-1] if rest else ""


def check_sandbox(name: str) -> str:
    if not isinstance(name, str) or not SANDBOX_RE.match(name):
        raise BadRequest("invalid sandbox name")
    return name


def check_chunk(chunk_id: str) -> str:
    if not isinstance(chunk_id, str) or not CHUNK_RE.match(chunk_id):
        raise BadRequest("invalid chunk id")
    return chunk_id


# ── fleet (CLI-backed) ──────────────────────────────────────────────────────────────────

class Fleet:
    """This profile's managed sandboxes, through the ``openshell`` CLI."""

    def __init__(self, cli: OpenShellCLI, owner: str, *, state: SessionState | None = None,
                 audit_path: Path | None = None):
        self.cli = cli
        self.owner = owner
        self.state = state
        self.audit_path = audit_path
        self._cache: tuple[float, list[dict]] | None = None
        self._cache_lock = threading.Lock()

    @property
    def selector(self) -> str:
        return f"{MANAGED_LABEL}=true,{OWNER_LABEL}={label_value(self.owner)}"

    # reads

    def _raw_list(self) -> list[dict]:
        return self.cli.list(self.selector)

    def require(self, name: str) -> dict:
        """The managed sandbox called *name*, or :class:`NotManaged`."""
        check_sandbox(name)
        for sb in self._raw_list():
            if sb.get("name") == name:
                return sb
        raise NotManaged(f"{name} is not a sandbox this profile manages")

    def sandboxes(self, *, fresh: bool = False) -> dict[str, Any]:
        """Every managed sandbox with its session, phase, policy version and pending count."""
        with self._cache_lock:
            if not fresh and self._cache and time.monotonic() - self._cache[0] < LIST_TTL_SECONDS:
                return {"sandboxes": self._cache[1], "errors": [], "cached": True}
        raw = self._raw_list()
        last_used = self.state.snapshot() if self.state else {}
        errors: list[str] = []

        def pending(sb: dict) -> tuple[str, int | None, int | None]:
            name = sb.get("name", "")
            if sb.get("phase") != "Ready":
                return name, None, None
            try:
                parsed = parse_rules(self.cli.run(["rule", "get", name], timeout=30))
            except OpenShellError as exc:
                errors.append(f"{name}: {exc}")
                return name, None, None
            chunks = parsed["chunks"]
            return name, sum(1 for c in chunks if c["status"] == "pending"), len(chunks)

        with ThreadPoolExecutor(max_workers=6) as pool:
            counts = {name: (p, t) for name, p, t in pool.map(pending, raw)}

        rows = []
        for sb in raw:
            name = sb.get("name", "")
            ann = sb.get("annotations") or {}
            key = ann.get(KEY_ANNOTATION) or (last_used.get(name) or {}).get("key") or ""
            p, total = counts.get(name, (None, None))
            rows.append({
                "name": name,
                "phase": sb.get("phase") or "Unknown",
                "key": key,
                "session_id": session_id_from_key(key),
                "image": ann.get(IMAGE_ANNOTATION) or "",
                "created_at": sb.get("created_at") or "",
                "last_used": (last_used.get(name) or {}).get("last_used"),
                "policy_version": sb.get("current_policy_version"),
                "pending": p,
                "rules": total,
            })
        rows.sort(key=lambda r: (-(r["pending"] or 0), -(r["last_used"] or 0), r["name"]))
        with self._cache_lock:
            self._cache = (time.monotonic(), rows)
        return {"sandboxes": rows, "errors": errors, "cached": False}

    def rules(self, name: str, status: str = "") -> dict[str, Any]:
        self.require(name)
        args = ["rule", "get", name]
        if status:
            if status not in RULE_STATUSES:
                raise BadRequest(f"status must be one of {', '.join(RULE_STATUSES)}")
            args += ["--status", status]
        out = self.cli.run(args, timeout=30)
        parsed = parse_rules(out)
        if not parsed["chunks"] and "No network rules" in out:
            parsed["empty"] = True
        return parsed

    def policy(self, name: str, rev: int = 0) -> dict[str, Any]:
        self.require(name)
        args = ["policy", "get", name, "--full"]
        if rev:
            if rev < 0:
                raise BadRequest("rev must be positive")
            args += ["--rev", str(int(rev))]
        current = parse_policy_text(self.cli.run(args, timeout=30))
        try:
            listing = json.loads(self.cli.run(["policy", "list", name, "-o", "json",
                                               "--page-size", "50"], timeout=30))
            revisions = listing.get("revisions") or []
        except (OpenShellError, ValueError) as exc:
            revisions, current["revisions_error"] = [], str(exc)
        current["revisions"] = revisions
        current["rev"] = rev
        return current

    def logs(self, name: str, *, lines: int = 300, source: str = "all",
             since: str = "", after: float | None = None) -> dict[str, Any]:
        """Recent log records. ``after`` (a record ts) returns only newer ones, for polling."""
        self.require(name)
        if source not in LOG_SOURCES:
            raise BadRequest(f"source must be one of {', '.join(LOG_SOURCES)}")
        lines = max(1, min(int(lines), MAX_LOG_LINES))
        args = ["logs", name, "-n", str(lines), "--source", source, "--color", "never"]
        if after is not None:
            # Window back to the last record we have (+ slack), then filter exactly.
            window = max(5, int(time.time() - float(after)) + 5)
            args += ["--since", f"{min(window, 86400)}s"]
        elif since:
            if not re.fullmatch(r"\d{1,6}[smhd]", since):
                raise BadRequest("since must look like 30s, 5m, 2h or 1d")
            args += ["--since", since]
        rows = parse_logs(self.cli.run(args, timeout=30))
        if after is not None:
            rows = [r for r in rows if r["ts"] is not None and r["ts"] >= float(after)]
        return {"lines": rows, "now": time.time()}

    # writes

    def for_session(self, session_id: str) -> dict | None:
        """The managed sandbox row whose container key belongs to *session_id*."""
        if not session_id:
            return None
        rows = self.sandboxes().get("sandboxes") or []
        matches = [r for r in rows if r.get("session_id") == session_id
                   or (r.get("key") or "").endswith(":" + session_id)]
        if not matches:
            return None
        matches.sort(key=lambda r: -(r.get("last_used") or 0))
        return matches[0]

    def denials(self, name: str, *, since: str = "30m", limit: int = 40) -> list[str]:
        """Recent DENIED network lines from the sandbox's log, newest first."""
        self.require(name)
        try:
            out = self.cli.run(["logs", name, "-n", "600", "--source", "sandbox", "--color",
                                "never", "--since", since], timeout=30)
        except OpenShellError:
            return []
        rows = [r for r in parse_logs(out) if r.get("decision") in ("DENIED", "BLOCKED")]
        lines, seen = [], set()
        for r in reversed(rows):
            msg = _ANSI_RE.sub("", r["message"]).strip()
            key = re.sub(r"\(\d+\)", "", msg)
            if key in seen:
                continue
            seen.add(key)
            lines.append(msg)
            if len(lines) >= limit:
                break
        return lines

    def _decide(self, name: str, chunk_id: str, action: str, reason: str = "",
                via: str = "desktop") -> dict[str, Any]:
        self.require(name)
        check_chunk(chunk_id)
        before = {c["chunk_id"]: c for c in parse_rules(self.cli.run(["rule", "get", name],
                                                                      timeout=30))["chunks"]}
        chunk = before.get(chunk_id)
        if chunk is None:
            raise NotManaged(f"no rule {chunk_id} in {name}")
        allowed = {"approve": ("pending", "rejected"), "reject": ("pending", "approved")}[action]
        if chunk["status"] not in allowed:
            raise BadRequest(f"cannot {action} a rule that is {chunk['status']}")
        args = ["rule", action, name, "--chunk-id", chunk_id]
        if action == "reject":
            args += ["--reason", reason[:MAX_REASON]]
        out = self.cli.run(args, timeout=90)
        self._invalidate()
        after = {c["chunk_id"]: c for c in parse_rules(self.cli.run(["rule", "get", name],
                                                                     timeout=30))["chunks"]}
        result = {"sandbox": name, "chunk_id": chunk_id, "action": action,
                  "from": chunk["status"], "status": (after.get(chunk_id) or {}).get("status"),
                  "rule": chunk.get("rule", ""), "output": out.strip()[:500]}
        self._audit({**result, "reason": reason[:MAX_REASON] if action == "reject" else "",
                     "endpoints": chunk.get("endpoints"), "binaries": chunk.get("binaries")},
                    via=via)
        return result

    def approve(self, name: str, chunk_id: str, *, via: str = "desktop") -> dict[str, Any]:
        return self._decide(name, chunk_id, "approve", via=via)

    def reject(self, name: str, chunk_id: str, reason: str = "", *,
               via: str = "desktop") -> dict[str, Any]:
        return self._decide(name, chunk_id, "reject", str(reason or "").strip(), via=via)

    def _invalidate(self) -> None:
        with self._cache_lock:
            self._cache = None

    def _audit(self, record: dict[str, Any], via: str = "desktop") -> None:
        if not self.audit_path:
            return
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"at": time.time(), "via": via, **record},
                                    sort_keys=True) + "\n")
        except OSError:
            pass  # the decision already happened; a full disk must not turn it into an error
