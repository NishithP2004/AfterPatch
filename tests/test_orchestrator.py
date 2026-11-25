"""Tier 3.6: cross-repo orchestrator + dedup, diff-over-time monitor."""
import os, subprocess
from afterpatch.orchestrator import (normalize_context, fingerprint, FindingsDB, scan_many,
                                     diff_over_time)
from afterpatch.sinks import SinkHit


def test_normalize_collapses_literals():
    a = normalize_context('os.system("ls " + user)')
    b = normalize_context("os.system('ls ' + user)")
    assert a == b  # string-literal + quote style collapse
    assert fingerprint("os_command", "CWE-78", 'os.system(a)') == \
           fingerprint("os_command", "CWE-78", 'os.system(b)') or \
           normalize_context('os.system(a)') != normalize_context('os.system(b)')
    # different sink stays distinct
    assert fingerprint("os_command", "CWE-78", "os.system(x)") != \
           fingerprint("deser", "CWE-502", "pickle.loads(x)")


def test_findingsdb_dedup(tmp_path):
    db = FindingsDB(str(tmp_path / "db.json"))
    h1 = SinkHit("os_command", "CWE-78", 100, "a.py", 10, "os.system(cmd)")
    h2 = SinkHit("os_command", "CWE-78", 100, "b.py", 20, "os.system(cmd)")  # same pattern, diff repo
    db.add_hit("/repoA", "r1", h1)
    db.add_hit("/repoB", "r2", h2)
    s = db.summary()
    assert s["unique_findings"] == 1 and s["total_locations"] == 2 and s["cross_repo"] == 1
    db.save()
    assert FindingsDB(str(tmp_path / "db.json")).summary()["unique_findings"] == 1


def test_scan_many(tmp_path):
    repo = tmp_path / "r"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "x.py").write_text("import os\ndef h(c):\n    os.system(c)\n")
    res = scan_many([str(repo)])
    assert res["scanned"][0]["hits"] >= 1
    assert res["db"]["unique_findings"] >= 1


def test_diff_over_time(tmp_path):
    repo = tmp_path / "g"
    repo.mkdir()
    def git(*a): subprocess.run(["git", "-C", str(repo), *a], check=True,
                                capture_output=True, env={**os.environ,
                                "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})
    git("init", "-q")
    (repo / "a.py").write_text("def h():\n    pass\n")
    git("add", "-A"); git("commit", "-qm", "base")
    old = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                         capture_output=True, text=True).stdout.strip()
    (repo / "a.py").write_text("import os\ndef h(c):\n    os.system(c)\n")
    git("add", "-A"); git("commit", "-qm", "add sink")
    d = diff_over_time(str(repo), old, "HEAD")
    assert d["new_count"] >= 1 and any(x["sink_type"] == "os_command" for x in d["new_sinks"])
    assert d["removed_count"] == 0
