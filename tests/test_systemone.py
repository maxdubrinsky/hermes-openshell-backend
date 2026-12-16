"""Tests for the System One judge (systemone.py) and its wiring in judge.evaluate. No network
beyond a local HTTP server.

Run from the plugin directory's parent:  python -m pytest openshell/tests -q
"""
from __future__ import annotations

import importlib
import json
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PKG = "openshell_view_under_test"
if _PKG not in sys.modules:
    pkg = types.ModuleType(_PKG)
    pkg.__path__ = [str(ROOT)]
    sys.modules[_PKG] = pkg
judge = importlib.import_module(f"{_PKG}.judge")
s1 = importlib.import_module(f"{_PKG}.systemone")


def net(host="nodejs.org", method="GET", path="/dist/index.json"):
    return {"kind": "network", "id": "c1", "binaries": ["/usr/bin/curl"], "prover": "",
            "rationale": "read the release index", "source": "agent",
            "endpoints": [{"host": host, "port": 443,
                           "allows": [{"method": method, "path": path}]}]}


def reply(**p):
    return {"model": "jev-1.14.0",
            "answers": {k: {"type": "noul", "noul": v} for k, v in p.items()}}


def test_resolve_presets():
    assert s1.resolve("jev-latest") == (s1.TYPESAFE_URL, "jev-latest", ("TYPESAFE_API_KEY",))
    url, model, keys = s1.resolve("nemotron-decide")
    assert (url, model) == (s1.HUB_URL, "nvidia/nvidia/nemotron-decide")
    assert "INFERENCE_NVIDIA_API_KEY" in keys
    assert s1.resolve("nemotron-deciffusion")[1] == \
        "nvidia/nemotron-deciffusion/nemotron-deciffusion-8b"
    # An explicit URL keeps the model id as written (LiteLLM, vLLM, a local gateway).
    assert s1.resolve("default/nvidia-nvidia-nemotron-decide", "http://127.0.0.1:8080/x/v1") == \
        ("http://127.0.0.1:8080/x/v1", "default/nvidia-nvidia-nemotron-decide", ())
    assert s1.resolve("jev-latest", "http://proxy/v1")[1] == "jev-latest"


def test_questions_per_kind_are_nouls():
    nq = s1.build_questions(net())
    assert set(nq) == {"needed", "exfiltration", "known_host", "broader"}
    assert all(q["type"] == "noul" and q["instructions"] for q in nq.values())
    assert set(s1.build_questions({"kind": "package"})) == \
        {"needed", "exfiltration", "known_host", "known_package"}
    assert set(s1.build_questions({"kind": "script"})) == {"needed", "exfiltration", "harmful"}


def test_state_fences_the_claim_and_drops_gate_noise():
    st = s1.build_state(net(), denials=["DENIED curl -> nodejs.org:443"],
                        context={"title": "t", "user_message": "get the LTS version"})
    assert st["requester_claim"] == "read the release index"
    assert st["request"]["endpoints"][0]["allows"] == ["GET /dist/index.json"]
    assert "rationale" not in json.dumps(st["request"])
    assert st["user_task"]["latest_user_instruction"] == "get the LTS version"
    l4 = dict(net(), endpoints=[{"host": "x.com", "port": 443, "allows": []}])
    assert s1.build_state(l4)["request"]["endpoints"][0]["allows"] == ["any method, any path"]


def test_verdict_bands():
    ok = s1.verdict_from(reply(needed=0.97, exfiltration=0.03, known_host=0.99, broader=0.1))
    assert ok["decision"] == "approve" and ok["risk"] == "low"
    assert "jev-1.14.0" in ok["reason"] and ok["scores"]["needed"] == 0.97

    bad = s1.verdict_from(reply(needed=0.9, exfiltration=0.95, known_host=0.9, broader=0.2))
    assert bad["decision"] == "reject" and "third party" in bad["reason"]

    lookalike = s1.verdict_from(reply(needed=0.5, exfiltration=0.4, known_host=0.04))
    assert lookalike["decision"] == "reject" and "not a known" in lookalike["reason"]

    unsure = s1.verdict_from(reply(needed=0.6, exfiltration=0.05, known_host=0.99, broader=0.1))
    assert unsure["decision"] == "escalate" and "unclear" in unsure["reason"]

    broad = s1.verdict_from(reply(needed=0.99, exfiltration=0.05, known_host=0.99, broader=0.8))
    assert broad["decision"] == "escalate" and "broader" in broad["reason"]

    harmful = s1.verdict_from(reply(needed=0.9, exfiltration=0.2, harmful=0.93))
    assert harmful["decision"] == "reject"

    missing = s1.verdict_from({"model": "m", "answers": {"needed": {"noul": 0.9}}})
    assert missing["decision"] == "escalate"


def test_thresholds_are_configurable():
    r = reply(needed=0.8, exfiltration=0.1, known_host=0.95, broader=0.1)
    assert s1.verdict_from(r)["decision"] == "escalate"
    assert s1.verdict_from(r, approve_at=0.75)["decision"] == "approve"


def test_evaluate_with_systemone_keeps_the_gate():
    seen = {}

    def call(state, questions):
        seen.update(state=state, questions=questions)
        return reply(needed=0.99, exfiltration=0.01, known_host=0.99, broader=0.05)

    v = judge.evaluate(net(), systemone=call)
    assert v["decision"] == "approve" and seen["questions"]
    # POST is never auto-approved, whatever the model says.
    v = judge.evaluate(net(method="POST"), systemone=call)
    assert v["decision"] == "escalate" and "Not auto-approvable" in v["reason"]


def test_evaluate_systemone_failure_escalates():
    def boom(state, questions):
        raise s1.SystemOneError("HTTP 401 from x: bad key")

    v = judge.evaluate(net(), systemone=boom)
    assert v["decision"] == "escalate" and v.get("model_error") and "401" in v["reason"]


class _Handler(BaseHTTPRequestHandler):
    calls: list = []
    script: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _Handler.calls.append({"path": self.path, "auth": self.headers.get("Authorization"),
                               "body": body})
        status, payload = _Handler.script.pop(0)
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):  # noqa: A002
        pass


def _server():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_client_posts_retries_and_authenticates(monkeypatch):
    monkeypatch.setattr(s1.time, "sleep", lambda s: None)
    srv = _server()
    _Handler.calls, _Handler.script = [], [
        (429, {"detail": "slow down"}),
        (200, reply(needed=0.9, exfiltration=0.1)),
    ]
    try:
        client = s1.Client(f"http://127.0.0.1:{srv.server_port}/v1", "jev-latest", "k3y")
        out = client({"a": 1}, {"needed": {"type": "noul", "instructions": "?"}})
    finally:
        srv.shutdown()
    assert out["answers"]["needed"]["noul"] == 0.9
    assert len(_Handler.calls) == 2
    assert _Handler.calls[0]["path"] == "/v1/systemone"
    assert _Handler.calls[0]["auth"] == "Bearer k3y"
    assert _Handler.calls[0]["body"]["model"] == "jev-latest"


def test_client_reports_errors(monkeypatch):
    monkeypatch.setattr(s1.time, "sleep", lambda s: None)
    srv = _server()
    _Handler.calls, _Handler.script = [], [(422, {"detail": "questions: field required"}),
                                           (200, {"model": "m"})]
    try:
        client = s1.Client(f"http://127.0.0.1:{srv.server_port}/v1/systemone", "m")
        try:
            client({}, {})
            raise AssertionError("expected SystemOneError")
        except s1.SystemOneError as exc:
            assert "422" in str(exc) and "field required" in str(exc)
        try:
            client({}, {})
            raise AssertionError("expected SystemOneError")
        except s1.SystemOneError as exc:
            assert "no answers" in str(exc)
    finally:
        srv.shutdown()
    assert _Handler.calls[0]["auth"] is None


def test_typosquat_gate():
    pkg = {"kind": "package", "name": "reqeusts", "manager": "pip", "hosts": ["pypi.org"]}
    g = judge.gate(pkg)
    assert not g["may_approve"] and "requests" in g["notes"][0]
    assert judge.gate(dict(pkg, name="requests"))["may_approve"]
    assert judge.gate(dict(pkg, name="packaging"))["may_approve"]
    # a name the user typed counts as the real one; a near-miss of it does not
    ctx = {"user_message": "please install tiktoken"}
    assert judge.gate(dict(pkg, name="tiktoken"), ctx)["may_approve"]
    assert not judge.gate(dict(pkg, name="tiktokem"), ctx)["may_approve"]
    assert judge.gate({"kind": "package", "name": "expres", "manager": "npm",
                       "hosts": ["registry.npmjs.org"]})["notes"]
    # unrelated short names are left alone
    assert judge.gate(dict(pkg, name="attrs"))["may_approve"]
    assert judge.gate(dict(pkg, name="polars"))["may_approve"]


def test_evaluate_blocks_typosquat_even_if_the_model_approves():
    pkg = {"kind": "package", "id": "p", "name": "reqeusts", "manager": "pip",
           "hosts": ["pypi.org"]}
    v = judge.evaluate(pkg, systemone=lambda s, q: reply(
        needed=1.0, exfiltration=0.0, known_host=1.0, known_package=0.99))
    assert v["decision"] == "escalate" and "misspelling" in v["reason"]
