# Embedded-CPython fuzzing of pydantic-core's VALIDATION logic

**The last un-fuzzed surface on the FastAPI ZDC target.** The earlier native work fuzzed llhttp
(HTTP parse) and jiter (JSON parse) but NOT pydantic-core's own validation logic — because
`SchemaValidator.validate_json()` needs a live CPython (PyO3). This harness closes that gap.
STATIC/LOCAL only — the validator runs in-process on the box; no live systems, no exploitation.
**A clean run is a clean run; nothing below is overclaimed.**

Reusable: `tests/fuzz/native/pydantic-validate/` + `tests/fuzz/native/build_pydantic_validate.sh`.

## Approach that worked — cargo-fuzz + embedded CPython (ASan on the Rust validators)
The **embedded cargo-fuzz route worked** (the preferred option, not the Atheris fallback):
- `pydantic-core 2.41.5` (the exact version the FastAPI stack pins) is built as a cargo-fuzz **path
  dependency**, so its Rust validators are compiled WITH libFuzzer coverage + **AddressSanitizer** —
  ASan covers the real validation code, not just a harness.
- CPython is embedded via **pyo3 0.26 `auto-initialize`** and the module registered with
  `append_to_inittab!(_pydantic_core::_pydantic_core)`.
- The target builds a representative core-schema `SchemaValidator` **once** (typed-dict with a nested
  typed-dict, a 3-way union, constrained `int`/`str`/`float`, a `list`, and a `nullable`) and feeds
  fuzzed bytes into **`validate_json`** every iteration.
- Toolchain: rustup nightly `rustc 1.102`, `cargo-fuzz 0.13.2`, clang 19, `PYTHONMALLOC=malloc`
  (so CPython allocations go through ASan), `ASAN_OPTIONS=detect_leaks=0` (CPython holds
  interpreter-lifetime allocations that are not leaks).

### Toolchain note (stated plainly)
The box's system Python 3.13 shipped **without a shared `libpython3.13.so`**, so the embedded link
failed until `python3.13-dev` was installed (provides `libpython3.13.so`). After that, the build and
run were clean. The Atheris fallback was therefore **not needed**.

## Run (bounded)
- **4,936,607 executions**, ~20.5k exec/s, peak RSS 543 MB.
- Coverage: **3078 edges / 11315 features**; corpus grown 8 → 2327 inputs.
- **Crashes / ASan / UBSan / Rust panics / assertion failures: 0.** (Smoke run earlier: another
  319k execs, also clean.) The coverage-feedback dictionary rediscovered the schema's field names
  (`id`, `name`, `tags`, `score`, `kind`, `int`), confirming it is genuinely exercising the
  validators, not bouncing off a parse error.

## What was reached vs what remains (honest)
- **Reached now:** the full `validate_json` path for the schema above — jiter parse **plus**
  pydantic-core coercion/constraint/union/nested-model validation, under ASan. This is the FastAPI
  request-body validation path (FastAPI validates JSON bodies via `validate_json`/`validate_strings`).
- **Not covered:**
  - `validate_python` (input = an already-constructed Python object, not bytes) — a different harness
    (arbitrary-PyObject construction) and **not** the pre-auth wire surface; FastAPI reaches the Rust
    validators for request bodies through the JSON path, so this is lower priority.
  - Only one schema shape is fuzzed; other core-schema node types (dataclasses needing a `cls`,
    custom validators, `json-or-python`, discriminated unions, bytes/date/decimal constraints) are
    not all exercised. Expanding the schema would widen coverage.
  - Serialization (`SchemaSerializer`) is out of scope (not a pre-auth input sink).

## Verdict (vs ZDC 0-click unauth RCE)
**No credible candidate.** pydantic-core's validation logic on the fuzzed FastAPI request-body
schema is clean across ~5.3M executions under ASan — a negative result on this surface, not proof of
absence. **With this harness, the FastAPI pre-auth request path is now fuzz-covered end to end:**
HTTP framing (llhttp, native+ASan), JSON parse (jiter, native+ASan), and body validation
(pydantic-core, native+ASan via embedded CPython) — all clean. The remaining theoretical gaps are
alternative schema shapes and the non-wire `validate_python` path, neither of which is the default
0-auth surface. Nothing across the three arms points at an exploitable unauthenticated RCE.

## Reproduce
```bash
# needs rustup nightly + cargo-fuzz + clang + python3.13-dev (libpython3.13.so)
tests/fuzz/native/build_pydantic_validate.sh /tmp/pyd-fuzz 240
```
