"""Native fuzz deliverable (SHOT 1): the reusable tree must stay intact.

These assert structure only — building/running the native fuzzers needs clang/node
(llhttp) and rustup-nightly+cargo-fuzz (jiter), which are not assumed in CI.
"""
import os
import stat

ROOT = os.path.join(os.path.dirname(__file__), "fuzz", "native")


def _nonempty(p):
    return os.path.isfile(p) and os.path.getsize(p) > 0


def test_llhttp_harness_tree():
    h = os.path.join(ROOT, "llhttp", "fuzz_parser.c")
    assert _nonempty(h)
    src = open(h).read()
    assert "llhttp_execute" in src and "LLVMFuzzerTestOneInput" in src
    seeds = os.listdir(os.path.join(ROOT, "llhttp", "seeds"))
    assert any(s.endswith(".bin") for s in seeds)


def test_jiter_harness_tree():
    for t in ("compare_to_serde.rs", "compare_skip.rs"):
        p = os.path.join(ROOT, "jiter", t)
        assert _nonempty(p)
        body = open(p).read()
        assert "fuzz_target!" in body and "::parse(" in body
    seeds = os.listdir(os.path.join(ROOT, "jiter", "seeds"))
    assert any(s.endswith(".json") for s in seeds)


def test_build_scripts_executable():
    for s in ("build_llhttp.sh", "build_jiter.sh"):
        p = os.path.join(ROOT, s)
        assert _nonempty(p)
        assert os.stat(p).st_mode & stat.S_IXUSR, f"{s} not executable"
        head = open(p).readline()
        assert head.startswith("#!")
