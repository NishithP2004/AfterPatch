# Native fuzzing — llhttp (C) + jiter (Rust) — the FastAPI 0-auth parse surface

**Why:** Atheris instruments Python bytecode only. FastAPI/uvicorn's default, pre-auth request
path bottoms out in two NATIVE parsers Atheris can't see: **llhttp** (the C HTTP parser vendored by
`httptools`) and **jiter** (the Rust JSON parser `pydantic-core` uses to parse request bodies).
This builds real coverage-guided fuzzers for both. STATIC/LOCAL only — parsers fuzzed in-process on
the box; no live systems, no network. **A clean run is a clean run; nothing below is overclaimed.**

Reusable tree: `tests/fuzz/native/{llhttp,jiter}` (vendored harness sources, seeds, `build_*.sh`).

## llhttp (C) — libFuzzer + AddressSanitizer + UBSan
- **Target:** `llhttp 9.4.4` generated C (`npm run build`). `httptools 0.9.0` tracks llhttp's
  `release` branch (vendored submodule `0e81579…`); 9.4.x is that line — this IS the FastAPI parser.
- **Harness:** llhttp's own `test/fuzzers/fuzz_parser.c` — drives `llhttp_init` + `llhttp_execute`
  with settings callbacks over fuzzed bytes (first 4 bytes pick type/lenient flags), request +
  response modes. Built: `clang-19 -fsanitize=fuzzer,address,undefined`.
- **Seeds:** 8 real HTTP requests/responses (keep-alive, chunked, duplicate Content-Length, TE+CL
  smuggling shapes, percent-encoded target).
- **Run (bounded):**
  - **16,879,909 executions**, ~104k exec/s, peak RSS 552 MB.
  - Coverage: **2718 edges / 8814 features**; corpus grown 8 → 1501 inputs.
  - **Crashes / ASan / UBSan reports: 0.** No memory-safety or UB finding.

## jiter (Rust) — cargo-fuzz (libFuzzer) + AddressSanitizer
- **Target:** `jiter 0.11.1` — the exact version `pydantic-core 2.41.5` pins. pydantic-core's
  `validate_json()` requires an embedded CPython (PyO3), so the honest standalone *native* parse
  surface is `jiter::JsonValue::parse`, exercised by jiter's two in-repo differential targets.
- **Toolchain:** rustup nightly `rustc 1.102-nightly` (cargo-fuzz needs `-Zsanitizer`),
  `cargo-fuzz 0.13.2`, ASan. (System `rustc 1.85` could NOT build cargo-fuzz — installed nightly.)
- **`compare_to_serde`** (jiter vs serde_json, values+errors must agree): **3,881,984 execs**,
  ~32k/s, cov 3037 / ft 12658. **0 crashes, 0 panics, 0 divergences.**
- **`compare_skip`** (`JsonValue::parse` vs `Jiter::next_skip` must agree): **7,017,486 execs**,
  ~58k/s, cov 2026 / ft 9196. **0 crashes, 0 panics, 0 divergences.**
- Combined ~**10.9M** JSON-parse executions under ASan, all clean.

## What was NOT reached (honest gaps)
- **pydantic-core validation logic** (`validate_python`/`validate_json`, coercion, constraint
  checks) is not fuzzed — it needs an embedded CPython + a constructed `SchemaValidator`; a
  standalone libFuzzer target would mostly exercise PyO3 glue. jiter covers the *parse* step only.
- **httptools' Cython glue** around llhttp isn't fuzzed; llhttp itself (the memory-unsafe surface)
  is. The Cython layer is thin and GC-managed.
- **jiter's Python-object materialization** (PyO3 `IntoPyObject`) is not fuzzed (same CPython reason).
- No response-side or multi-message/pipelining state fuzzing beyond what llhttp's harness drives.

## Verdict (vs ZDC 0-click unauth RCE)
**No credible candidate.** Both native parsers on FastAPI's default pre-auth path are clean across
~28M total executions under ASan/UBSan. This is a *negative* result on the fuzzed surface, not proof
of absence — the un-fuzzed pydantic-core validation logic and the Cython/PyO3 boundaries remain
un-probed and would need an embedded-CPython harness to reach.

## Reproduce
```bash
# llhttp (needs clang + node):
tests/fuzz/native/build_llhttp.sh /tmp/llhttp-fuzz
/tmp/llhttp-fuzz/llhttp_fuzz -max_total_time=180 tests/fuzz/native/llhttp/seeds
# jiter (needs rustup nightly + cargo-fuzz):
tests/fuzz/native/build_jiter.sh /tmp/jiter-fuzz compare_to_serde 120
tests/fuzz/native/build_jiter.sh /tmp/jiter-fuzz compare_skip 120
```
