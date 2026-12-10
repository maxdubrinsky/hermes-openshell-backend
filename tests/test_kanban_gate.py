"""Tests for the Kanban pre_tool_call safety gate (kanban_gate.py). No Hermes imports needed."""
from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PKG = "openshell_view_under_test"
if _PKG not in sys.modules:
    pkg = types.ModuleType(_PKG)
    pkg.__path__ = [str(ROOT)]
    sys.modules[_PKG] = pkg
kanban_gate = importlib.import_module(f"{_PKG}.kanban_gate")


def test_blocks_kanban_unblock():
    res = kanban_gate.check_kanban_call("kanban_unblock", {"task_id": "t_123"})
    assert res is not None and res["action"] == "block"
    assert "unblock" in res["message"].lower()


def test_ignores_read_only_and_other_tools():
    for name in ("kanban_list", "kanban_show", "kanban_attachments", "kanban_comment", "terminal"):
        assert kanban_gate.check_kanban_call(name, {"task_id": "t_1"}) is None


def test_rejects_unknown_assignee_with_real_profiles():
    res = kanban_gate.check_kanban_call(
        "kanban_create",
        {"title": "run bench", "assignee": "eddie", "body": "do it"},
        known_profiles=["default", "host"],
    )
    assert res is not None and res["action"] == "block"
    assert "eddie" in res["message"]
    assert "host" in res["message"] and "default" in res["message"]


def test_gates_kanban_create_with_per_task_rule_key():
    a = kanban_gate.check_kanban_call(
        "kanban_create",
        {
            "title": "Bench heavy pi vs stripped pi",
            "assignee": "host",
            "body": "Run 12 tasks on the host box.",
            "workspace_kind": "dir",
            "workspace_path": "/tmp/bench",
            "skills": ["pi-agent-operations"],
            "priority": 2,
        },
        known_profiles=["default", "host"],
    )
    b = kanban_gate.check_kanban_call(
        "kanban_create",
        {
            "title": "Different task",
            "assignee": "host",
            "body": "Something else.",
        },
        known_profiles=["default", "host"],
    )
    assert a is not None and a["action"] == "approve"
    assert b is not None and b["action"] == "approve"
    assert a["rule_key"] != b["rule_key"]
    assert a["rule_key"].startswith("openshell:kanban_create:host:")
    assert "Bench heavy pi vs stripped pi" in a["message"]
    assert "workspace=dir:/tmp/bench" in a["message"]
    assert "skills=pi-agent-operations" in a["message"]
    assert "Run 12 tasks on the host box." in a["message"]
