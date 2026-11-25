"""Coverage-guided fuzz harness registry + launcher (Atheris / libFuzzer).

Targets the DEFAULT, 0-auth request-parsing surface of a uvicorn/FastAPI deployment:
raw HTTP bytes (httptools, h11) and multipart/form-data bodies (python-multipart, the
Starlette glue). These parsers run before any application/auth code, so a crash here is a
pre-auth bug on the real attack surface.

This module only *launches* a harness as a subprocess (Atheris takes over the process via
atheris.Fuzz()), passing libFuzzer flags. It never fuzzes a live system - everything is
in-process parsing of attacker-shaped bytes.
"""
from __future__ import annotations
import os
import subprocess
import sys

FUZZ_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "fuzz")

# harness name -> (script, seed-corpus dir, target lib, instrumentable?)
HARNESSES = {
    "httptools":  ("fuzz_httptools.py",  "corpus_httptools",  "httptools (llhttp, C ext)", False),
    "h11":        ("fuzz_h11.py",        "corpus_h11",        "h11 (pure-Python HTTP/1.1)", True),
    "multipart":  ("fuzz_multipart.py",  "corpus_multipart",  "python-multipart", True),
    "starlette":  ("fuzz_starlette.py",  "corpus_starlette",  "starlette multipart glue", True),
}


def available() -> bool:
    try:
        import atheris  # noqa: F401
        return True
    except Exception:
        return False


def list_harnesses() -> list[dict]:
    out = []
    for name, (script, corpus, lib, instr) in HARNESSES.items():
        out.append({
            "name": name,
            "script": os.path.join("tests", "fuzz", script),
            "corpus": os.path.join("tests", "fuzz", corpus),
            "target": lib,
            "python_coverage_instrumentable": instr,
            "note": "" if instr else "C extension: Atheris cannot instrument it; runs as blind "
                                     "fuzzing. Use a native libFuzzer/AFL++ build of the C lib for "
                                     "coverage-guided results.",
        })
    return out


def run(name: str, max_total_time: int = 60, runs: int | None = None,
        extra: list[str] | None = None) -> int:
    if name not in HARNESSES:
        raise ValueError(f"unknown harness {name!r}; choices: {sorted(HARNESSES)}")
    if not available():
        raise RuntimeError("atheris is not installed (pip install atheris)")
    script, corpus, _lib, _instr = HARNESSES[name]
    script_path = os.path.join(FUZZ_DIR, script)
    corpus_path = os.path.join(FUZZ_DIR, corpus)
    cmd = [sys.executable, script_path]
    if runs is not None:
        cmd.append(f"-atheris_runs={runs}")
    else:
        cmd.append(f"-max_total_time={max_total_time}")
    cmd += (extra or [])
    cmd.append(corpus_path)
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.call(cmd, env=env)
