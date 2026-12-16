"""Tests for sandbox_view: parsers against real `openshell` 0.1.9 output, Fleet against a fake CLI.

Run from the plugin directory's parent:  python -m pytest openshell/tests -q
(or: python openshell/tests/test_sandbox_view.py)
"""
from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PKG = "openshell_view_under_test"
if _PKG not in sys.modules:
    pkg = types.ModuleType(_PKG)
    pkg.__path__ = [str(ROOT)]
    sys.modules[_PKG] = pkg
sv = importlib.import_module(f"{_PKG}.sandbox_view")
sessions = importlib.import_module(f"{_PKG}.sessions")

RULES = """Network Rules:  (version 5, 3 chunks)

  Chunk: 5e3a1933-4c30-4ce7-8690-a104305a1303
  Status: pending
  Rule: allow_provider_local_443
  Binary: /usr/bin/curl
  Confidence: 65%
  Rationale: Allow curl to connect to provider.local:443 (HTTPS).
  Prover: prover: no new findings
  Candidate: 7a1e7fb9ba39
  Endpoints: provider.local:443 [L4]
  Binaries: /usr/bin/curl

  Chunk: 6309a1dd-b8e9-4e30-acc4-88e63d96a7a6
  Status: rejected
  Rule: allow_provider_local_80
  Binary: /usr/bin/curl
  Confidence: 75%
  Rationale: Allow curl to connect to provider.local:80 (HTTP).
  Prover: prover: no new findings
  Candidate: 2fad994e306a
  Endpoints: provider.local:80 [L4]
  Binaries: /usr/bin/curl
  Hits: 6 (first seen 2026-12-03 21:43:55, last seen 2026-12-03 21:54:09)

  Chunk: 00d0dfce-75e8-450d-9b3a-ad357d89b90a
  Status: approved
  Rule: agent_api_github_com_get
  Binary: /usr/bin/git
  Rationale: Clone docs.
  Endpoints: api.github.com:443 [L7]
    Rules:
      Status: nested-should-not-win
      GET /repos/**
"""

LOGS = """[1796336022.743] [gateway] [INFO ] [openshell_driver_kubernetes::driver] Fetching sandbox from Kubernetes
[1796336435.839] [sandbox] [INFO ] [openshell_core::grpc_client] renewed gateway and Sandbox Protocol credentials in-place
[1775014132.690] [sandbox] [OCSF ] [ocsf] NET:OPEN [MED] DENIED /usr/bin/curl(64) -> httpbin.org:443 [policy:- engine:opa]
  continuation of the previous message
"""

POLICY = """Version:      2
Hash:         8a747bcd931d
Status:       Effective
Source:       sandbox
---
version: 1
filesystem_policy:
  read_only:
    - /
"""


def test_parse_rules_fields_and_nesting():
    parsed = sv.parse_rules(RULES)
    assert parsed["version"] == 5
    a, b, c = parsed["chunks"]
    assert a["chunk_id"] == "5e3a1933-4c30-4ce7-8690-a104305a1303"
    assert a["status"] == "pending" and a["rule"] == "allow_provider_local_443"
    assert a["prover"] == "no new findings"
    assert a["endpoints"] == [{"host": "provider.local", "port": 443, "layer": "L4",
                               "layer_detail": "L4", "allows": [], "access": ""}]
    assert a["source"] == "draft"
    assert a["binaries"] == ["/usr/bin/curl"] and a["confidence_pct"] == 65 and a["hits_count"] == 0
    assert b["hits_count"] == 6 and b["first_seen"] == "2026-12-03 21:43:55"
    assert b["last_seen"] == "2026-12-03 21:54:09"
    assert c["status"] == "approved", "a nested Status: line must not override the chunk's"
    assert c["endpoints"][0]["layer"] == "L7" and c["confidence_pct"] is None
    assert any("GET /repos/**" in line for line in c["raw"]), "unparsed lines are kept in raw"


def test_parse_rules_empty():
    assert sv.parse_rules("No network rules for sandbox 'hx-1'\n") == {"version": None, "chunks": []}


def test_parse_logs():
    rows = sv.parse_logs("\x1b[32m" + LOGS)
    assert len(rows) == 3
    assert rows[0]["source"] == "gateway" and rows[0]["level"] == "INFO"
    assert rows[0]["target"] == "openshell_driver_kubernetes::driver"
    assert rows[2]["level"] == "OCSF" and rows[2]["decision"] == "DENIED"
    assert rows[2]["message"].endswith("continuation of the previous message")
    assert rows[1]["ts"] == 1796336435.839


def test_parse_policy_text():
    p = sv.parse_policy_text(POLICY)
    assert p["meta"]["version"] == "2" and p["meta"]["status"] == "Effective"
    assert p["yaml"].startswith("version: 1") and "read_only" in p["yaml"]


def test_validation():
    for bad in ("", "-g", "Hx-1", "a/b", "x" * 64, "--chunk-id"):
        try:
            sv.check_sandbox(bad)
        except sv.BadRequest:
            continue
        raise AssertionError(f"accepted {bad!r}")
    sv.check_sandbox("hx-197565030dd6")
    for bad in ("", "-x", "a b", "../x"):
        try:
            sv.check_chunk(bad)
        except sv.BadRequest:
            continue
        raise AssertionError(f"accepted {bad!r}")
    assert sv.session_id_from_key("session:20261203_203843_517d62") == "20261203_203843_517d62"
    assert sv.session_id_from_key("default") == ""
    assert sv.session_id_from_key("profile:sandbox:session:20261207_203716_04b5d0") == \
        "20261207_203716_04b5d0"
    key = "session:agent:main:local:dm:local-3d5a12"
    assert sv.session_id_from_key(key) == "local-3d5a12"
    assert sv.session_id_from_key("profile:sandbox:" + key) == "local-3d5a12"


L7_RULES = """Network Rules:  (version 1, 1 chunk)

  Chunk: 9c91f9b0-7651-4591-acc2-31644e933f8a
  Status: pending
  Rule: agent_api_github_com_get
  Binary: /usr/bin/curl
  Confidence: 75%
  Rationale: read jq releases
  Prover: prover: no new findings
  Candidate: 3123b595f68b
  Endpoints: api.github.com:443 [L7 rest, allow GET /repos/jqlang/jq/**], pypi.org:443 [L4]
  Binaries: /usr/bin/curl
"""


def test_parse_l7_endpoints():
    (chunk,) = sv.parse_rules(L7_RULES)["chunks"]
    gh, pypi = chunk["endpoints"]
    assert gh["host"] == "api.github.com" and gh["port"] == 443 and gh["layer"] == "L7"
    assert gh["allows"] == [{"method": "GET", "path": "/repos/jqlang/jq/**"}]
    assert pypi == {"host": "pypi.org", "port": 443, "layer": "L4", "layer_detail": "L4",
                    "allows": [], "access": ""}
    assert chunk["source"] == "agent"


def test_parse_read_only_draft():
    (ep,) = sv.parse_endpoints("pypi.org:443 [L7 rest, access=read-only]")
    assert ep["layer"] == "L7" and ep["access"] == "read-only"
    assert {a["method"] for a in ep["allows"]} == {"GET", "HEAD", "OPTIONS"}


class FakeCLI:
    """Stands in for OpenShellCLI: canned sandbox list, per-sandbox rule text, call log."""

    def __init__(self, rules: dict[str, str]):
        self.rules_text = dict(rules)
        self.calls: list[list[str]] = []
        self.status: dict[tuple[str, str], str] = {}

    def list(self, selector: str):
        assert selector == "hermes.managed=true,hermes.owner=default"
        return [
            {"name": "hx-aaa", "phase": "Ready", "current_policy_version": 3,
             "annotations": {"hermes.task-key": "session:S1", "hermes.image": "img:1"}},
            {"name": "hx-bbb", "phase": "Stopped", "annotations": {"hermes.task-key": "default"}},
        ]

    def run(self, args, *, timeout=60):
        self.calls.append(list(args))
        if args[:2] == ["rule", "get"]:
            text = self.rules_text.get(args[2], "No network rules")
            for (sb, cid), st in self.status.items():
                if sb == args[2]:
                    text = text.replace(f"Chunk: {cid}\n  Status: pending", f"Chunk: {cid}\n  Status: {st}")
            return text
        if args[:2] == ["rule", "approve"]:
            self.status[(args[2], args[4])] = "approved"
            return "Approved"
        if args[:2] == ["rule", "reject"]:
            self.status[(args[2], args[4])] = "rejected"
            return "Rejected"
        if args[:2] == ["policy", "get"]:
            return POLICY
        if args[:2] == ["policy", "list"]:
            return json.dumps({"revisions": [{"version": 2, "status": "loaded"}]})
        if args[0] == "logs":
            return LOGS
        raise AssertionError(f"unexpected call {args}")


def _fleet(tmp_path, cli=None):
    cli = cli or FakeCLI({"hx-aaa": RULES})
    return sv.Fleet(cli, "default", audit_path=tmp_path / "decisions.jsonl"), cli


def test_fleet_list(tmp_path):
    fleet, cli = _fleet(tmp_path)
    data = fleet.sandboxes()
    rows = {r["name"]: r for r in data["sandboxes"]}
    assert rows["hx-aaa"]["pending"] == 1 and rows["hx-aaa"]["rules"] == 3
    assert rows["hx-aaa"]["session_id"] == "S1" and rows["hx-aaa"]["policy_version"] == 3
    assert rows["hx-bbb"]["pending"] is None, "no rule calls for a sandbox that is not Ready"
    assert data["sandboxes"][0]["name"] == "hx-aaa", "sandboxes with pending rules sort first"
    assert not any(c[:3] == ["rule", "get", "hx-bbb"] for c in cli.calls)
    assert fleet.sandboxes()["cached"] is True


def test_fleet_refuses_unmanaged(tmp_path):
    fleet, cli = _fleet(tmp_path)
    for call in (lambda: fleet.rules("hx-zzz"), lambda: fleet.approve("hx-zzz", "abc"),
                 lambda: fleet.logs("hx-zzz")):
        try:
            call()
        except sv.NotManaged:
            continue
        raise AssertionError("unmanaged sandbox accepted")
    assert not any(c[0] in ("rule", "logs") for c in cli.calls)


def test_approve_reject_flow(tmp_path):
    fleet, cli = _fleet(tmp_path)
    pending = "5e3a1933-4c30-4ce7-8690-a104305a1303"
    res = fleet.approve("hx-aaa", pending)
    assert res["from"] == "pending" and res["status"] == "approved"
    assert ["rule", "approve", "hx-aaa", "--chunk-id", pending] in cli.calls
    try:
        fleet.approve("hx-aaa", "00d0dfce-75e8-450d-9b3a-ad357d89b90a")  # already approved
    except sv.BadRequest:
        pass
    else:
        raise AssertionError("approving an approved rule must be refused")
    try:
        fleet.reject("hx-aaa", "not-a-real-chunk")
    except sv.NotManaged:
        pass
    else:
        raise AssertionError("unknown chunk must be refused")
    res = fleet.reject("hx-aaa", "00d0dfce-75e8-450d-9b3a-ad357d89b90a", "too broad " * 100)
    assert res["action"] == "reject" and res["from"] == "approved"
    reject_call = next(c for c in cli.calls if c[:2] == ["rule", "reject"])
    assert len(reject_call[-1]) <= sv.MAX_REASON
    audit = [json.loads(l) for l in (tmp_path / "decisions.jsonl").read_text().splitlines()]
    assert [a["action"] for a in audit] == ["approve", "reject"] and audit[0]["via"] == "desktop"


def test_logs_and_policy(tmp_path):
    fleet, cli = _fleet(tmp_path)
    out = fleet.logs("hx-aaa", lines=99999, source="sandbox")
    args = next(c for c in cli.calls if c[0] == "logs")
    assert args[args.index("-n") + 1] == str(sv.MAX_LOG_LINES) and "--color" in args
    assert len(out["lines"]) == 3
    newer = fleet.logs("hx-aaa", after=1796336400.0)
    assert [r["ts"] for r in newer["lines"]] == [1796336435.839]
    try:
        fleet.logs("hx-aaa", source="everything")
    except sv.BadRequest:
        pass
    else:
        raise AssertionError("bad source accepted")
    pol = fleet.policy("hx-aaa")
    assert pol["meta"]["version"] == "2" and pol["revisions"][0]["version"] == 2


if __name__ == "__main__":
    import tempfile
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            with tempfile.TemporaryDirectory() as d:
                fn(Path(d)) if fn.__code__.co_argcount else fn()
            print("ok", name)
