"""Ghidra bindiff: diff logic + autodetect (no Ghidra required for the unit tests)."""
import json
from afterpatch import bindiff


def test_diff_exports(tmp_path):
    old = {"parse_request": {"hash": "aaa", "ninsn": 50, "entry": "0x1", "size": 50},
           "helper": {"hash": "hhh", "ninsn": 10, "entry": "0x2", "size": 10},
           "gone": {"hash": "ggg", "ninsn": 5, "entry": "0x3", "size": 5}}
    new = {"parse_request": {"hash": "bbb", "ninsn": 58, "entry": "0x1", "size": 58},  # changed
           "helper": {"hash": "hhh", "ninsn": 10, "entry": "0x2", "size": 10},          # same
           "new_fn": {"hash": "nnn", "ninsn": 7, "entry": "0x9", "size": 7}}            # added
    jo, jn = tmp_path / "o.json", tmp_path / "n.json"
    jo.write_text(json.dumps(old)); jn.write_text(json.dumps(new))
    deltas = bindiff.diff_exports(str(jo), str(jn))
    by = {d["name"]: d for d in deltas}
    assert "helper" not in by                       # unchanged dropped
    assert by["parse_request"]["status"] == "changed"
    assert by["parse_request"]["sink_hint"] is True  # 'parse'/'request' name hint
    assert by["new_fn"]["status"] == "added"
    assert by["gone"]["status"] == "removed"
    # the changed sink-hint function ranks first
    assert deltas[0]["name"] == "parse_request"


def test_sink_name_hints():
    assert bindiff.SINK_NAME_HINTS.search("rdbLoadLuaScript")
    assert bindiff.SINK_NAME_HINTS.search("parseHeaderLine")
    assert not bindiff.SINK_NAME_HINTS.search("xyzzy_unrelated")
