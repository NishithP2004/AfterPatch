# Fuzzing the FastAPI / uvicorn default 0-auth request path — results

**Target surface:** the parsers that run on raw socket bytes *before any application or auth
code* in a uvicorn/FastAPI deployment — the real pre-auth attack surface of the FastAPI Zero
Day Cloud target. Harnesses: Atheris (libFuzzer) in-process; see `tests/fuzz/`.

**Date:** 2026-11-25 (box). **Scope:** STATIC/LOCAL — in-process library fuzzing only; no
server stood up, no network, no exploitation.

## Toolchain reality on the box
- **Atheris 3.1.0 installed** (prebuilt cp313 manylinux wheel — no clang build needed). Works.
- Target libs pinned/installed for fuzzing: `httptools 0.9.0`, `h11 0.16.0`,
  `python-multipart 0.0.34`, `starlette 1.10.0`.
- **AFL++ / native libFuzzer on the C lib: NOT set up.** `clang` installs on the box, but a
  coverage-instrumented llhttp build (the thing that would make httptools fuzzing meaningful) was
  not wired this run — see the httptools caveat below. This is called out, not faked.

## Campaign (300 s each, after a warm seed corpus)

| Harness | Target | Runs | Coverage (edges / features) | Crashes | Verdict |
|---------|--------|------|-----------------------------|---------|---------|
| `h11` | h11 pure-Python HTTP/1.1 | 2,469,009 | 260 / 1043 | **0** | clean |
| `multipart` | python-multipart parser | 1,719,551 | 152 / 753 | **0** | clean |
| `starlette` | Starlette multipart glue | 1,232,466 | 161 / 802 | **0** | clean |
| `httptools` | httptools/llhttp (C ext) | 194,725,999 | **none (blind)** | **0** | inconclusive |

A clean run is reported as a clean run: no uncaught exceptions, no crash artifacts, no hangs.

## What was and was NOT reached
- **h11 / multipart / starlette**: coverage-guided and genuinely instrumented (Atheris sees the
  Python bytecode). The corpora converged (cov plateaued), i.e. the state machines were
  exercised broadly — header parsing, boundary handling, chunked bodies, charset/limit paths.
  Still, 300 s is a *smoke* budget; a real campaign is hours-to-days with a richer seed corpus
  and dictionaries. No bug ≠ no bug exists.
- **httptools (the DEFAULT uvicorn parser)**: `httptools` is a C extension wrapping llhttp, so
  **Atheris cannot instrument it** — the 195M runs were *blind* (no coverage feedback), which is
  near-worthless for finding a deep parser bug. The real memory-safety surface here needs a
  **native libFuzzer/AFL++ build of llhttp with ASan**. That is the single highest-value next
  step for the FastAPI target and is NOT done here.
- **pydantic-core (Rust)** and **uvicorn's asyncio protocol layer**: out of scope for these
  Python harnesses; pydantic-core needs `cargo fuzz`.

## Honest verdict
No crashes surfaced on the instrumentable Python layers in a short campaign, and the highest-risk
component (llhttp, C) was only fuzzed blind. **This did NOT surface a credible 0-click unauth-RCE
candidate.** The credible path forward for the FastAPI target is a native ASan+libFuzzer harness
on llhttp and a `cargo fuzz` harness on pydantic-core — a multi-day effort, not a smoke run.

## Reproduce
```bash
cd patch-intel && . .venv/bin/activate && export PYTHONPATH=.
python -m afterpatch.cli fuzz --list
python -m afterpatch.cli fuzz h11        --max-total-time 300
python -m afterpatch.cli fuzz multipart  --max-total-time 300
python -m afterpatch.cli fuzz starlette  --max-total-time 300
python -m afterpatch.cli fuzz httptools  --max-total-time 300   # blind (C ext)
```
