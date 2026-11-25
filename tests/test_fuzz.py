"""Fuzz harness registry + a short real Atheris run (h11, pure-Python)."""
import pytest
from patchintel import fuzz


def test_registry():
    names = {h["name"] for h in fuzz.list_harnesses()}
    assert {"httptools", "h11", "multipart", "starlette"} <= names
    # C-extension target is honestly flagged as not Python-instrumentable
    ht = next(h for h in fuzz.list_harnesses() if h["name"] == "httptools")
    assert ht["python_coverage_instrumentable"] is False


@pytest.mark.skipif(not fuzz.available(), reason="atheris not installed")
@pytest.mark.parametrize("name", ["h11", "multipart", "starlette"])
def test_short_fuzz_run_no_crash(name):
    # a short bounded run must exit 0 (no uncaught exception / crash artifact)
    rc = fuzz.run(name, runs=1500)
    assert rc == 0, f"{name} harness crashed (rc={rc})"
