"""Commit-history variant sweep tests (synthetic git repo)."""
import os
import subprocess
import tempfile
import pytest

from patchintel import histsweep


def _run(cwd, *a):
    subprocess.run(["git", "-C", cwd, *a], check=True, capture_output=True, text=True)


def _init_repo(root):
    _run(root, "init", "-q")
    _run(root, "config", "user.email", "t@t")
    _run(root, "config", "user.name", "t")


def _commit(root, msg):
    _run(root, "add", "-A")
    _run(root, "commit", "-q", "-m", msg)


def test_silent_fix_and_invariant():
    with tempfile.TemporaryDirectory() as root:
        _init_repo(root)
        # v1: a file with a guard token and a command sink
        p = os.path.join(root, "srv.py")
        open(p, "w").write(
            "import subprocess\n"
            "def is_path_safe(x):\n"
            "    # validate_ guard token present\n"
            "    return x in ('a','b')\n"
            "def run(cmd):\n"
            "    subprocess.Popen(cmd, shell=True)\n"
        )
        _commit(root, "initial import")
        # v2: a security-shaped commit that changes the sink but cites NO CVE -> silent_fix
        open(p, "w").write(
            "import subprocess\n"
            "def is_path_safe(x):\n"
            "    return x in ('a','b')\n"
            "def run(cmd):\n"
            "    subprocess.Popen(cmd, shell=False)  # hardening: avoid shell injection\n"
        )
        _commit(root, "hardening: avoid shell injection in run()")
        # v3: remove the guard token entirely -> reintroduced_invariant (guard_removed)
        open(p, "w").write(
            "import subprocess\n"
            "def run(cmd):\n"
            "    subprocess.Popen(cmd, shell=False)\n"
        )
        _commit(root, "refactor: drop helper")

        res = histsweep.sweep(root, target="synthetic", max_commits=50, use_github=False)
        classes = res["by_class"]
        assert res["security_commits"] >= 1
        # the 'hardening' commit cites no CVE -> silent_fix surfaced
        assert classes.get("silent_fix", 0) >= 1
        # removing the 'validate_' token is caught as a reintroduced invariant
        assert any(c["klass"] == "reintroduced_invariant" and c["sink_type"] == "guard_removed"
                   for c in res["candidates"])


def test_noise_filter():
    assert histsweep._is_noise("tests/test_x.py")
    assert histsweep._is_noise("lib/zstd-1.5.7/foo.c")
    assert histsweep._is_noise("third_party/x/y.c")
    assert not histsweep._is_noise("src/server/handler.c")
