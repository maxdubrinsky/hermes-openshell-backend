"""Tests for file transfer helpers, CLI target resolution and owner resolution (no sandbox needed).

Run from the plugin directory's parent:  python -m pytest openshell/tests -q
(or: python openshell/tests/test_transfer.py)
"""
from __future__ import annotations

import importlib
import sys
import tarfile
import tempfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_PKG = "openshell_transfer_under_test"
if _PKG not in sys.modules:
    pkg = types.ModuleType(_PKG)
    pkg.__path__ = [str(ROOT)]
    sys.modules[_PKG] = pkg
transfer = importlib.import_module(f"{_PKG}.transfer")
cli = importlib.import_module(f"{_PKG}.cli")
owner = importlib.import_module(f"{_PKG}.owner")


def _raises(fn, *args, exc=ValueError):
    try:
        fn(*args)
    except exc:
        return True
    raise AssertionError(f"{fn.__name__}{args} did not raise {exc.__name__}")


def test_relative_under():
    assert transfer.relative_under("/sandbox/.hermes", "/sandbox/.hermes/attachments/a.pdf") == "attachments/a.pdf"
    assert transfer.relative_under("/sandbox/.hermes/", "/sandbox/.hermes/x") == "x"
    for bad in ("/sandbox/.hermes", "/sandbox/.hermes/../etc/passwd", "/etc/passwd",
                "/sandbox/.hermes-other/x", "relative/x"):
        _raises(transfer.relative_under, "/sandbox/.hermes", bad)


def test_pack_names_relative_to_base_and_skips_links():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "a.txt").write_text("hello")
        (tmp / "link").symlink_to(tmp / "a.txt")
        out = tmp / "out.tar"
        n = transfer.pack([(str(tmp / "a.txt"), "/b/attachments/a.txt"),
                           (str(tmp / "link"), "/b/attachments/link")], "/b", out)
        assert n == 1
        with tarfile.open(out) as tar:
            (member,) = tar.getmembers()
            assert member.name == "attachments/a.txt" and member.isreg()
            assert member.uid == 0 and member.mode == 0o644
            assert tar.extractfile(member).read() == b"hello"
        _raises(transfer.pack, [(str(tmp / "a.txt"), "/elsewhere/a.txt")], "/b", tmp / "bad.tar")


ROWS = [
    {"name": "sbx-aaa", "key": "profile:sandbox:session:20261207_185630_7d9172", "last_used": 10},
    {"name": "sbx-bbb", "key": "profile:sandbox:session:agent:local:dm:local-53fe85", "last_used": 30},
    {"name": "sbx-ccc", "key": "profile:sandbox:session:agent:local:dm:local-99aa00", "last_used": None},
]


def test_resolve_target():
    assert cli.resolve_target("sbx-aaa", ROWS) == "sbx-aaa"
    assert cli.resolve_target("20261207_185630", ROWS) == "sbx-aaa"
    assert cli.resolve_target("53fe85", ROWS) == "sbx-bbb"
    assert cli.resolve_target("latest", ROWS) == "sbx-bbb"
    assert cli.resolve_target("hermes-dev", ROWS, fixed="hermes-dev") == "hermes-dev"
    _raises(cli.resolve_target, "local-", ROWS)        # ambiguous
    _raises(cli.resolve_target, "nope", ROWS)          # no match
    _raises(cli.resolve_target, "latest", [])          # nothing to pick
    _raises(cli.resolve_target, "", ROWS)              # empty never matches every key


def test_key_profile():
    assert owner.key_profile("profile:sandbox:session:x") == "sandbox"
    assert owner.key_profile("default") is None
    assert owner.key_profile("session:abc") is None
    assert owner.key_profile("profile:Bad:x") is None


def test_owner_for_prefers_the_key(monkeypatch=None):
    original = owner.profile_name
    owner.profile_name = lambda: "default"
    try:
        assert owner.owner_for("profile:sandbox:session:x") == "sandbox"
        assert owner.owner_for("session:abc") == "default"
        assert owner.owner_for(None) == "default"
    finally:
        owner.profile_name = original


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok", name)
