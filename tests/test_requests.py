"""Tests for the decision model (judge.py) and tool requests (toolreq.py). No CLI, no LLM.

Run from the plugin directory's parent:  python -m pytest openshell/tests -q
"""
from __future__ import annotations

import hashlib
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
judge = importlib.import_module(f"{_PKG}.judge")
toolreq = importlib.import_module(f"{_PKG}.toolreq")


def net(host="api.github.com", port=443, allows=(("GET", "/repos/**"),), prover="no new findings"):
    return {"kind": "network", "id": "c1", "rule": "agent_x", "binaries": ["/usr/bin/curl"],
            "prover": prover, "rationale": "fetch releases", "source": "agent",
            "endpoints": [{"host": host, "port": port,
                           "allows": [{"method": m, "path": p} for m, p in allows]}]}


# ── gate ────────────────────────────────────────────────────────────────────────────────

def test_gate_allows_a_narrow_public_get():
    assert judge.gate(net()) == {"may_approve": True, "notes": []}


def test_gate_blocks_what_a_model_must_not_approve():
    cases = {
        "L4": net(allows=()),
        "POST": net(allows=(("POST", "/upload"),)),
        "port": net(port=8443),
        "IP": net(host="10.0.0.5"),
        "internal": net(host="vault.internal"),
        "single-label": net(host="registry"),
        "prover": net(prover="credential_reach_expansion"),
    }
    for label, item in cases.items():
        g = judge.gate(item)
        assert not g["may_approve"], label
        assert g["notes"], label


def test_gate_packages_and_scripts():
    assert judge.gate({"kind": "package", "manager": "pip", "hosts": ["pypi.org"]})["may_approve"]
    assert not judge.gate({"kind": "package", "manager": "apt", "hosts": []})["may_approve"]
    assert judge.gate({"kind": "script", "size": 1000})["may_approve"]
    assert not judge.gate({"kind": "script", "size": 10**6})["may_approve"]


# ── verdict parsing and combination ─────────────────────────────────────────────────────

def test_parse_verdict_fails_closed():
    assert judge.parse_verdict("")["decision"] == "escalate"
    assert judge.parse_verdict("sure, approve it")["decision"] == "escalate"
    assert judge.parse_verdict('{"decision": "yolo"}')["decision"] == "escalate"
    v = judge.parse_verdict('thinking...\n{"decision": "Approve", "risk": "low", "reason": "ok"}')
    assert v == {"decision": "approve", "risk": "low", "reason": "ok"}


def test_combine_never_lets_a_model_approve_past_the_gate():
    out = judge.combine({"may_approve": False, "notes": ["L4 rule"]},
                        {"decision": "approve", "risk": "low", "reason": "looks fine"})
    assert out["decision"] == "escalate" and "L4 rule" in out["reason"]
    out = judge.combine({"may_approve": True, "notes": []},
                        {"decision": "reject", "risk": "high", "reason": "paste site"},
                        can_reject=False)
    assert out["decision"] == "escalate"


def test_evaluate_uses_the_model_and_survives_its_failure():
    seen = {}

    def llm(messages):
        seen["messages"] = messages
        return json.dumps({"decision": "approve", "risk": "low", "reason": "GitHub API read"})

    v = judge.evaluate(net(), llm, denials=["DENIED curl -> api.github.com:443"],
                       context={"title": "t", "user_message": "build jq"})
    assert v["decision"] == "approve"
    payload = json.loads(seen["messages"][1]["content"])
    assert payload["request"]["requester_claim"] == "fetch releases"
    assert payload["user_task"]["latest_user_instruction"] == "build jq"

    def broken(_):
        raise TimeoutError("slow")
    assert judge.evaluate(net(), broken)["decision"] == "escalate"


def test_autopilot_modes_claims_and_ledger(tmp_path):
    ap = judge.Autopilot(tmp_path, default_mode="advise")
    assert ap.mode("hx-a") == "advise"
    ap.set_mode("hx-a", "auto")
    assert ap.mode("hx-a") == "auto" and ap.mode("hx-b") == "advise"
    assert ap.claim("hx-a", "c1") is True
    assert ap.claim("hx-a", "c1") is False  # in progress
    ap.record("hx-a", "c1", {"decision": "reject", "reason": "nope"})
    assert ap.claim("hx-a", "c1") is False  # decided
    assert ap.verdicts_for("hx-a")["c1"]["decision"] == "reject"
    assert ap.verdicts_for("hx-b") == {}
    ap.claim("hx-a", "c2")
    ap.release("hx-a", "c2")
    assert ap.claim("hx-a", "c2") is True


# ── tool requests ───────────────────────────────────────────────────────────────────────

SCRIPT = "#!/usr/bin/env python3\nprint('hello')\n"


def test_script_request_approve_installs_pinned_copy(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    rec = tr.add_script(sandbox="hx-a", session_key="session:s1", name="hello-tool",
                        description="prints hello", content=SCRIPT, source_path="/sandbox/h.py")
    assert rec["interpreter"] == "python3"
    assert rec["sha256"] == hashlib.sha256(SCRIPT.encode()).hexdigest()
    assert [r["id"] for r in tr.pending()] == [rec["id"]]
    out = tr.decide(rec["id"], "approve", actor="operator")
    assert out["status"] == "approved" and out["effect"]["installed"] == "hello-tool"
    assert (tmp_path / "tools" / "hello-tool" / "hello-tool").read_text() == SCRIPT
    assert [t["name"] for t in tr.tools()] == ["hello-tool"]
    entries = dict((remote, host) for host, remote in tr.sync_entries("/sandbox/.hermes"))
    assert "/sandbox/.hermes/tools/hello-tool/hello-tool" in entries
    index = Path(entries["/sandbox/.hermes/tools/INDEX.md"]).read_text()
    assert "python3 /sandbox/.hermes/tools/hello-tool/hello-tool" in index
    try:
        tr.decide(rec["id"], "reject", actor="operator")
        raise AssertionError("a decided request must not be decided again")
    except ValueError:
        pass
    assert tr.revoke("hello-tool") and tr.tools() == []


def test_script_request_validation(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    for kwargs in ({"name": "Bad Name"}, {"description": " "}, {"content": "x" * (70 * 1024)},
                   {"interpreter": "perl"}):
        base = dict(sandbox="hx-a", session_key="", name="ok-tool", description="d",
                    content="echo hi\n", source_path="/sandbox/x.sh")
        base.update(kwargs)
        try:
            tr.add_script(**base)
            raise AssertionError(f"accepted {kwargs}")
        except ValueError:
            pass


def test_package_request_grants_registry_and_records_backlog(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    rec = tr.add_package(sandbox="hx-a", session_key="", name="PyYAML", manager="pip",
                         intent="parse the CI config")
    assert rec["name"] == "pyyaml" and rec["hosts"] == ["pypi.org", "files.pythonhosted.org"]
    calls = []
    out = tr.decide(rec["id"], "approve", actor="autopilot",
                    grant=lambda r: calls.append(r["id"]) or {"chunk_ids": ["c9"]})
    assert calls == [rec["id"]]
    assert out["effect"]["chunk_ids"] == ["c9"] and "pip install" in out["effect"]["install_hint"]
    assert tr.image_backlog()[0]["name"] == "pyyaml"

    apt = tr.add_package(sandbox="hx-a", session_key="", name="jq", manager="apt",
                         intent="json")
    out = tr.decide(apt["id"], "approve", actor="operator", grant=lambda r: 1 / 0)
    assert "image backlog" in out["effect"]["note"]

    broken = tr.add_package(sandbox="hx-a", session_key="", name="left-pad", manager="npm",
                            intent="x")
    out = tr.decide(broken["id"], "approve", actor="operator", grant=lambda r: 1 / 0)
    assert out["status"] == "approved" and "grant_error" in out["effect"]


def test_reject_keeps_reason(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    rec = tr.add_package(sandbox="hx-a", session_key="", name="nmap", manager="apt",
                         intent="scan")
    out = tr.decide(rec["id"], "reject", actor="operator", reason="no scanners")
    assert out["status"] == "rejected" and out["reason"] == "no scanners"
    assert tr.image_backlog() == []


def test_identical_pending_request_is_not_queued_twice(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    kw = dict(sandbox="sb", session_key="k", name="lts", description="d", content="print(1)\n",
              source_path="/sandbox/x.py")
    a = tr.add_script(**kw)
    b = tr.add_script(**dict(kw, description="reworded, more persuasive"))
    assert b["duplicate"] and b["id"] == a["id"]
    c = tr.add_script(**dict(kw, content="print(2)\n"))
    assert not c.get("duplicate") and c["id"] != a["id"]
    p1 = tr.add_package(sandbox="sb", session_key="k", name="pyyaml", manager="pip", intent="x")
    assert tr.add_package(sandbox="sb", session_key="k", name="pyyaml", manager="pip",
                          intent="y")["id"] == p1["id"]
    assert len(tr.pending()) == 3


# ── tool_access (session-scoped Hermes tool grants) ─────────────────────────────────────

def test_tool_access_grant_isolation_and_revoke(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    rec = tr.add_tool_access(
        sandbox="hx-a", session_key="session:s1", scope="toolset", name="browser",
        toolset="browser", tools=["browser_exec", "browser_cdp"],
        tool_summaries=[{"name": "browser_exec", "description": "Drive a real browser"}],
        intent="Verify the deployed page renders.",
    )
    assert rec["kind"] == "tool_access" and rec["status"] == "pending"
    assert not tr.is_tool_granted("hx-a", "browser_exec")

    # Duplicate pending request returns the existing one.
    dup = tr.add_tool_access(
        sandbox="hx-a", session_key="session:s1", scope="toolset", name="browser",
        toolset="browser", tools=["browser_exec", "browser_cdp"], intent="reworded",
    )
    assert dup["duplicate"] and dup["id"] == rec["id"]

    # Approval activates grant ONLY for hx-a, never hx-b.
    approved = tr.decide(rec["id"], "approve", actor="operator")
    assert approved["status"] == "approved"
    assert approved["effect"]["granted_tools"] == ["browser_exec", "browser_cdp"]
    assert tr.is_tool_granted("hx-a", "browser_exec")
    assert tr.is_tool_granted("hx-a", "browser_cdp")
    assert not tr.is_tool_granted("hx-b", "browser_exec")
    assert len(tr.active_tool_grants("hx-a")) == 1

    # Revocation takes effect immediately.
    revoked = tr.revoke_grant(rec["id"], actor="operator", reason="done browsing")
    assert revoked["status"] == "revoked" and revoked["revoke_reason"] == "done browsing"
    assert not tr.is_tool_granted("hx-a", "browser_exec")
    assert tr.active_tool_grants("hx-a") == []

    # Revoking again fails cleanly.
    try:
        tr.revoke_grant(rec["id"], actor="operator")
        raise AssertionError("revoking a non-approved grant must fail")
    except ValueError:
        pass


def test_tool_access_validation(tmp_path):
    tr = toolreq.ToolRequests(tmp_path)
    for kwargs in (
        {"scope": "global"},
        {"name": "bad name!"},
        {"tools": []},
        {"intent": "   "},
    ):
        base = dict(sandbox="hx-a", session_key="", scope="tool", name="image_generate",
                    tools=["image_generate"], intent="make a chart")
        base.update(kwargs)
        try:
            tr.add_tool_access(**base)
            raise AssertionError(f"accepted {kwargs}")
        except ValueError:
            pass


def test_gate_and_systemone_for_tool_access():
    item = {
        "kind": "tool_access", "id": "t1", "sandbox": "hx-a", "scope": "toolset",
        "name": "browser", "toolset": "browser", "tools": ["browser_exec"],
        "intent": "inspect page", "auto_approvable": False,
    }
    # Deterministic gate blocks auto-approval by default.
    g = judge.gate(item)
    assert not g["may_approve"] and g["notes"]
    # Even if an LLM says approve, combine escalates it to the operator.
    v = judge.evaluate(item, lambda _m: json.dumps({"decision": "approve", "risk": "low", "reason": "needed"}))
    assert v["decision"] == "escalate"
    # Opt-in allowlist permits auto-approval.
    g2 = judge.gate({**item, "auto_approvable": True})
    assert g2["may_approve"]

    # System One questions & state handle tool_access cleanly.
    s1 = importlib.import_module(f"{_PKG}.systemone")
    st = s1.build_state(item, context={"title": "check UI", "user_message": "open the page"})
    assert st["request"]["name"] == "browser" and st["requester_claim"] == "inspect page"
    qs = s1.build_questions(item)
    assert set(qs) == {"needed", "exfiltration", "broader"}

