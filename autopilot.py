"""Hermes wiring for the decision model: the LLM call, session context, and the runner that
judges (and in ``auto`` mode applies) a sandbox's pending requests.

The pure parts live in ``judge.py`` (gate, prompt, parsing, ledger), ``sandbox_view.py``
(chunks) and ``toolreq.py`` (tool requests). This module is the only one that imports
Hermes, and only lazily, so the desktop backend and the CLI can import it cheaply.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable

from . import judge
from . import systemone as s1
from .grants import Advisor
from .sandbox_view import Fleet, session_id_from_key
from .toolreq import MANAGER_BINARIES, REGISTRY_HOSTS, ToolRequests

logger = logging.getLogger(__name__)

JUDGE_TASK = "openshell_judge"


def aux_llm(messages: list[dict]) -> str:
    """One call through Hermes' auxiliary client (``auxiliary.openshell_judge.*`` in config)."""
    from agent.auxiliary_client import call_llm, extract_content_or_reasoning
    resp = call_llm(task=JUDGE_TASK, messages=messages, temperature=0, max_tokens=1200,
                    timeout=90)
    text = extract_content_or_reasoning(resp, max_reasoning_chars=4000)
    if not text.strip():
        try:
            finish = resp.choices[0].finish_reason
        except Exception:
            finish = None
        if finish == "content_filter":
            # The provider's safety filter would not discuss the request: that is a signal,
            # not an outage. Escalate with it rather than retrying.
            return json.dumps({"decision": "escalate", "risk": "high",
                               "reason": "The decision model's provider refused to judge this "
                                         "request (content filter); treat it as suspicious."})
        raise RuntimeError(f"empty reply (finish_reason={finish})")
    return text


def secret(name: str, home: Path | None = None) -> str:
    """A credential by env-var name: the profile's secret scope, its ``.env``, the process."""
    if not name:
        return ""
    try:
        from agent.secret_scope import get_secret
        value = get_secret(name)
        if value:
            return value
    except Exception:  # no scope in a background thread under multiplexing
        pass
    if home is not None:
        try:
            from agent.secret_scope import load_env_file
            value = load_env_file(Path(home) / ".env").get(name)
            if value:
                return value
        except Exception:
            pass
    return os.environ.get(name, "")


def systemone_client(s: dict[str, Any], home: Path | None = None) -> s1.Client:
    """The System One client for ``settings_from`` output; raises when nothing is usable."""
    url, model, key_names = s1.resolve(s["judge_model"], s["judge_url"])
    if not model:
        raise s1.SystemOneError("terminal.openshell_judge_model is not set")
    names = [s["judge_key_env"]] if s["judge_key_env"] else list(key_names)
    if url:
        # The key Hermes itself stores for this endpoint (a custom provider on the same URL).
        try:
            from hermes_cli.config_secret_refs import endpoint_api_key_env
            names.append(endpoint_api_key_env(url.rstrip("/").removesuffix("/systemone")))
        except Exception:
            pass
    api_key = next((v for v in (secret(n, home) for n in names) if v), "")
    return s1.Client(url, model, api_key, timeout=s["judge_timeout"])


def describe_judge(s: dict[str, Any]) -> str:
    """One line naming the configured judge, for the CLI and the API's /health."""
    if s["judge"] != "systemone":
        return f"llm (Hermes auxiliary task {JUDGE_TASK})"
    url, model, _ = s1.resolve(s["judge_model"], s["judge_url"])
    return (f"systemone {model or '(no model set)'} at {url or '(no url)'} "
            f"(approve at {s['approve_at']:.2f}, reject at {s['reject_at']:.2f})")


def session_context(home: Path, key: str) -> dict[str, str]:
    """Title and latest user message of the session that owns *key* (best effort).

    *key* is a container key (``[profile:<p>:]session:<id>``) or a gateway session key
    (``agent:<p>:local:dm:<id>``); either way the session id is its last ``:`` segment.
    """
    sid = session_id_from_key(key) or (key.rsplit(":", 1)[-1] if key and key != "default" else "")
    db = Path(home) / "state.db"
    if not sid or not db.exists():
        return {}
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=2)
        try:
            row = con.execute("select id, title from sessions where id = ? or session_key = ? "
                              "order by started_at desc limit 1", (sid, sid)).fetchone()
            if not row:
                return {}
            msg = con.execute("select content from messages where session_id = ? and "
                              "role = 'user' order by id desc limit 1", (row[0],)).fetchone()
        finally:
            con.close()
    except sqlite3.Error as exc:
        logger.debug("openshell autopilot: session context unavailable: %s", exc)
        return {}
    return {"session_id": row[0], "title": row[1] or "",
            "user_message": (msg[0] if msg and isinstance(msg[0], str) else "")[:2000]}


def network_item(sandbox: str, chunk: dict) -> dict[str, Any]:
    return {"kind": "network", "id": chunk.get("chunk_id"), "sandbox": sandbox,
            "rule": chunk.get("rule"), "binaries": chunk.get("binaries") or [],
            "endpoints": chunk.get("endpoints") or [], "prover": chunk.get("prover"),
            "rationale": chunk.get("rationale"), "hits_count": chunk.get("hits_count"),
            "source": chunk.get("source")}


def tool_item(record: dict) -> dict[str, Any]:
    return {**record, "kind": record.get("kind")}


class Runner:
    """Judge one profile's pending requests; apply verdicts where the sandbox is in auto."""

    def __init__(self, fleet: Fleet, autopilot: judge.Autopilot, tools: ToolRequests, *,
                 home: Path, exe: str, gateway: str = "",
                 llm: Callable[[list[dict]], str] | None = None, can_reject: bool = True,
                 systemone: Callable[[Any, dict], dict] | None = None,
                 thresholds: dict[str, float] | None = None):
        self.fleet = fleet
        self.autopilot = autopilot
        self.tools = tools
        self.home = Path(home)
        self.exe = exe
        self.gateway = gateway
        self.llm = llm or aux_llm
        self.can_reject = can_reject
        self.systemone = systemone
        self.thresholds = thresholds or {}

    # ── effects ───────────────────────────────────────────────────────────────────────

    def grant_fn(self, record: dict) -> dict:
        """Registry access for an approved package, in the record's sandbox."""
        adv = Advisor(record["sandbox"], self.exe, self.gateway)
        manager = record["manager"]
        binaries = adv.which(list(MANAGER_BINARIES.get(manager, ())))
        return adv.grant_registry(list(REGISTRY_HOSTS.get(manager, ())), binaries,
                                  f"install {manager} package {record['name']}",
                                  f"{manager}_{record['name']}")

    def decide_tool(self, request_id: str, action: str, *, actor: str, reason: str = "") -> dict:
        return self.tools.decide(request_id, action, actor=actor, reason=reason,
                                 grant=self.grant_fn)

    # ── judging ───────────────────────────────────────────────────────────────────────

    def _evidence(self, sandbox: str, key: str, host_filter: list[str] | None = None):
        try:
            denials = self.fleet.denials(sandbox)
        except Exception:
            denials = []
        if host_filter:
            hosts = [h for h in host_filter if h]
            denials = [d for d in denials if any(h in d for h in hosts)] or denials[:5]
        return denials, session_context(self.home, key)

    def judge_item(self, sandbox: str, key: str, item: dict) -> dict:
        hosts = [e.get("host") for e in item.get("endpoints") or []] or item.get("hosts")
        denials, context = self._evidence(sandbox, key, hosts)
        verdict = judge.evaluate(item, self.llm, denials=denials, context=context,
                                 can_reject=self.can_reject, systemone=self.systemone,
                                 thresholds=self.thresholds)
        verdict["kind"] = item.get("kind")
        return verdict

    def run_one(self, row: dict, item: dict, *, mode: str | None = None,
                force: bool = False) -> dict | None:
        """Judge *item* once (claimed in the ledger) and apply it in auto mode."""
        sandbox, item_id = row["name"], str(item.get("id"))
        mode = mode or self.autopilot.mode(sandbox)
        if mode == "off" and not force:
            return None
        if not self.autopilot.claim(sandbox, item_id):
            existing = self.autopilot.verdict(sandbox, item_id)
            return existing if existing and existing.get("decision") else None
        try:
            verdict = self.judge_item(sandbox, row.get("session_hint") or row.get("key") or "",
                                      item)
        except Exception as exc:
            self.autopilot.release(sandbox, item_id)
            logger.warning("openshell autopilot: judging %s/%s failed: %s", sandbox, item_id, exc)
            return None
        verdict.update(mode=mode, applied=False)
        if mode == "auto" and verdict["decision"] in ("approve", "reject"):
            try:
                self.apply(sandbox, item, verdict)
                verdict["applied"] = True
            except Exception as exc:
                verdict["apply_error"] = str(exc)[:300]
                logger.warning("openshell autopilot: applying %s to %s/%s failed: %s",
                               verdict["decision"], sandbox, item_id, exc)
        return self.autopilot.record(sandbox, item_id, verdict)

    def apply(self, sandbox: str, item: dict, verdict: dict) -> None:
        reason = f"Autopilot: {verdict.get('reason')}"
        if item["kind"] == "network":
            if verdict["decision"] == "approve":
                self.fleet.approve(sandbox, item["id"], via="autopilot")
            else:
                self.fleet.reject(sandbox, item["id"], reason, via="autopilot")
        else:
            self.decide_tool(item["id"], verdict["decision"], actor="autopilot", reason=reason)

    def sweep(self, *, only: str = "") -> list[dict]:
        """One pass over every managed sandbox whose mode is not ``off``."""
        out: list[dict] = []
        rows = self.fleet.sandboxes(fresh=True).get("sandboxes") or []
        for row in rows:
            name = row["name"]
            if only and name != only:
                continue
            mode = self.autopilot.mode(name)
            if mode == "off" or row.get("phase") != "Ready":
                continue
            done = self.autopilot.verdicts_for(name)
            if row.get("pending"):
                for chunk in self.fleet.rules(name, "pending").get("chunks") or []:
                    if chunk["chunk_id"] in done:
                        continue
                    v = self.run_one(row, network_item(name, chunk), mode=mode)
                    if v:
                        out.append({"sandbox": name, "id": chunk["chunk_id"], **v})
            for record in self.tools.for_sandbox(name, status="pending"):
                if record["id"] in done:
                    continue
                v = self.run_one(row, tool_item(record), mode=mode)
                if v:
                    out.append({"sandbox": name, "id": record["id"], **v})
        return out


class Sweeper:
    """Background loop in the desktop backend: one sweep every *interval* seconds.

    Only one process per profile home sweeps (an ``flock`` on ``autopilot.sweep.lock``), so
    a second backend on the same home stays idle instead of judging twice.
    """

    def __init__(self, runner_factory: Callable[[], Runner], lock_path: Path,
                 interval: float = 15.0):
        self.factory = runner_factory
        self.lock_path = Path(lock_path)
        self.interval = interval
        self._thread: threading.Thread | None = None
        self._lock_fh = None
        self.last: dict[str, Any] = {}

    def start(self) -> bool:
        if self._thread and self._thread.is_alive():
            return True
        import fcntl
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.lock_path, "w")
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._lock_fh = fh
        self._thread = threading.Thread(target=self._loop, name="openshell-autopilot",
                                        daemon=True)
        self._thread.start()
        return True

    def _loop(self) -> None:
        while True:
            started = time.time()
            try:
                runner = self.factory()
                if runner.autopilot.default_mode != "off" or any(
                        m != "off" for m in
                        (runner.autopilot.modes.read().get("sandboxes") or {}).values()):
                    results = runner.sweep()
                    self.last = {"at": started, "judged": len(results)}
            except Exception as exc:
                self.last = {"at": started, "error": str(exc)[:300]}
                logger.debug("openshell autopilot sweep failed: %s", exc)
            time.sleep(self.interval)


def build_runner(*, home: Path, exe: str, gateway: str, owner: str, cfg: dict,
                 fleet: Fleet | None = None, llm: Callable[[list[dict]], str] | None = None
                 ) -> Runner:
    """The runner for one profile home (state under ``<home>/openshell``)."""
    from .sessions import OpenShellCLI, SessionState
    state_dir = Path(home) / "openshell"
    fleet = fleet or Fleet(OpenShellCLI(exe, gateway), owner,
                           state=SessionState(state_dir / "sessions.json"),
                           audit_path=state_dir / "decisions.jsonl")
    s = settings_from(cfg)
    systemone = thresholds = None
    if s["judge"] == "systemone" and llm is None:
        thresholds = {"approve_at": s["approve_at"], "reject_at": s["reject_at"]}
        try:
            systemone = systemone_client(s, Path(home))
        except Exception as exc:
            # Misconfigured: every request escalates with this reason instead of silently
            # falling back to a different judge.
            def systemone(state, questions, _exc=exc):  # noqa: E306
                raise _exc
    return Runner(fleet, judge.Autopilot(state_dir, default_mode=s["default_mode"]),
                  ToolRequests(state_dir), home=Path(home), exe=exe, gateway=gateway,
                  llm=llm, can_reject=s["can_reject"], systemone=systemone,
                  thresholds=thresholds)


def env_flag(raw: Any, default: bool) -> bool:
    if raw in (None, ""):
        return default
    return str(raw).strip().lower() not in ("0", "false", "no", "off")


def _setting(cfg: dict, key: str, default: Any = "") -> Any:
    env = os.getenv(key.upper())
    if env not in (None, ""):
        return env
    value = cfg.get(key)
    return default if value in (None, "") else value


def _probability(raw: Any, default: float) -> float:
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return value if 0.5 <= value <= 1.0 else default


def settings_from(cfg: dict) -> dict[str, Any]:
    """Autopilot settings from ``terminal.openshell_*`` (env ``OPENSHELL_*`` wins).

    ``openshell_judge``: ``llm`` (Hermes' auxiliary chat model, task ``openshell_judge``) or
    ``systemone`` (a ``/v1/systemone`` decision model: ``openshell_judge_model``, optional
    ``openshell_judge_url`` / ``openshell_judge_key_env``, thresholds
    ``openshell_judge_approve_at`` / ``openshell_judge_reject_at``).
    """
    mode = str(_setting(cfg, "openshell_autopilot", "off")).strip().lower()
    model = str(_setting(cfg, "openshell_judge_model")).strip()
    kind = str(_setting(cfg, "openshell_judge", "systemone" if model else "llm")).strip().lower()
    try:
        timeout = float(_setting(cfg, "openshell_judge_timeout", 30))
    except (TypeError, ValueError):
        timeout = 30.0
    return {"default_mode": mode if mode in judge.MODES else "off",
            "can_reject": env_flag(_setting(cfg, "openshell_autopilot_reject"), True),
            "judge": "systemone" if kind in ("systemone", "system_one", "decision") else "llm",
            "judge_model": model,
            "judge_url": str(_setting(cfg, "openshell_judge_url")).strip(),
            "judge_key_env": str(_setting(cfg, "openshell_judge_key_env")).strip(),
            "judge_timeout": timeout,
            "approve_at": _probability(_setting(cfg, "openshell_judge_approve_at"),
                                       s1.DEFAULT_APPROVE_AT),
            "reject_at": _probability(_setting(cfg, "openshell_judge_reject_at"),
                                      s1.DEFAULT_REJECT_AT)}
