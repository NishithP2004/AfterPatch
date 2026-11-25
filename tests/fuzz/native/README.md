# Native fuzzers — FastAPI's pre-auth C/Rust parse surface

Atheris (see `../`) instruments Python only. These two targets fuzz the NATIVE parsers that the
default, unauthenticated FastAPI/uvicorn request path actually runs — the surface Atheris can't see.
Results: `findings/fuzz-native.md`. STATIC/LOCAL only; a clean run is a clean run.

## llhttp (C HTTP parser under httptools)
```bash
./build_llhttp.sh /tmp/llhttp-fuzz          # needs clang + node
/tmp/llhttp-fuzz/llhttp_fuzz -max_total_time=180 llhttp/seeds
```
Harness: `llhttp/fuzz_parser.c` (llhttp's own target), built with
`-fsanitize=fuzzer,address,undefined`. Seeds: `llhttp/seeds/*.bin` (4 control bytes + raw HTTP).

## jiter (Rust JSON parser under pydantic-core)
```bash
rustup toolchain install nightly && cargo +nightly install cargo-fuzz   # one-time
./build_jiter.sh /tmp/jiter-fuzz compare_to_serde 120    # jiter vs serde_json differential
./build_jiter.sh /tmp/jiter-fuzz compare_skip 120        # parse vs skip differential
```
`jiter/*.rs` are reference copies of jiter 0.11.1's in-repo targets over `JsonValue::parse` (the
exact function pydantic-core uses for request bodies). pydantic-core's own `validate_json()` needs an
embedded CPython (PyO3) and is NOT fuzzed here — documented as a gap in the findings.

Built binaries, corpora, and clones are intentionally kept out of git (see `.gitignore`).


## pydantic-core validation logic (embedded CPython)
```bash
# needs rustup nightly + cargo-fuzz + clang + python3.13-dev (shared libpython)
../native/build_pydantic_validate.sh /tmp/pyd-fuzz 240
```
`pydantic-validate/validate_json.rs` builds a representative `SchemaValidator` and fuzzes
`validate_json` with **pydantic-core 2.41.5 compiled under ASan** (path dep) + embedded CPython
(pyo3 auto-initialize). This covers the validation logic the jiter-only fuzzer could not reach.
Ran clean (~5.3M execs, 0 crashes); see `findings/fuzz-pydantic-validate.md`.
