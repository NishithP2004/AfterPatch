# Fuzz harnesses — default-exposed, 0-auth request parsing (FastAPI/uvicorn target)

Coverage-guided (Atheris/libFuzzer) harnesses against the parsers that run **before any
application or auth code** in a uvicorn/FastAPI deployment. A crash in any of these is a
pre-auth bug on the real attack surface of the FastAPI Zero Day Cloud target.

| Harness | Target | Atheris coverage | Notes |
|---------|--------|------------------|-------|
| `h11` | h11 pure-Python HTTP/1.1 state machine | yes | uvicorn `--http h11` |
| `multipart` | python-multipart streaming parser | yes | FastAPI `Form()/UploadFile`; CVE-2024-53981 lived here |
| `starlette` | Starlette multipart glue + header parsing | yes | charset/limit/header handling |
| `httptools` | httptools (llhttp, C extension) | **no** | default uvicorn parser; Atheris can't instrument a C ext — runs blind. For coverage-guided results build llhttp with a native libFuzzer/AFL++ target. |

## Run

```bash
cd patch-intel && . .venv/bin/activate && export PYTHONPATH=.
# via CLI (time budget)
python -m afterpatch.cli fuzz h11 --max-total-time 120
python -m afterpatch.cli fuzz multipart --max-total-time 300
# or directly (libFuzzer flags pass through)
python tests/fuzz/fuzz_h11.py -max_total_time=120 tests/fuzz/corpus_h11
# fixed iteration count
python -m afterpatch.cli fuzz starlette --runs 200000
# enumerate harnesses + atheris availability
python -m afterpatch.cli fuzz --list
```

Seed corpora live in `corpus_*/` (valid HTTP requests / multipart bodies). A crash writes a
`crash-<sha1>` artifact in the CWD; reproduce with
`python tests/fuzz/fuzz_<name>.py crash-<sha1>`.

## Honest limitations
- **httptools/llhttp is a C extension** — Atheris instruments Python bytecode only, so that
  harness is *blind* (no coverage feedback). The real memory-safety bugs in the default uvicorn
  path need a native libFuzzer/AFL++ build of llhttp; that toolchain (clang+ASan on the C lib)
  is the right next step and is not wired here.
- pydantic-core is Rust; not covered by these Python harnesses (needs `cargo fuzz`).
- These fuzz **library internals in-process** — they do not stand up or attack a live server.
