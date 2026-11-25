# Tier 2.5 — Fuzzing orchestration

New module `afterpatch/fuzzorch.py` + `afterpatch fuzzorch`. Removes the per-target hand-work that
Shots 1/2 required by turning a ranked pre-auth entrypoint into a runnable, coverage-guided harness.

## What it does
- **Templatized harness generation** (`generate_harness` / `orchestrate`): from a ranked pre-auth
  sink it derives the enclosing function (the entrypoint callable) and the dotted module path, picks
  an input grammar from the CWE, and writes a complete Atheris harness (`atheris.instrument_imports`,
  `FuzzedDataProvider` decode for the input type, benign-exception filter) — plus a seed corpus dir
  and a grammar dict. Each stub documents that its import line may need adjusting for the project's
  package layout.
- **Grammar-aware mutation** (`grammar_dict`): emits a libFuzzer `-dict` of structural tokens per
  grammar — HTTP (verbs, `Transfer-Encoding: chunked`, CRLF framing), JSON (`{ } [ ] : , null
  \u0000 1e309`), multipart (boundary/Content-Disposition), form (`= & %00 %0a`).
- **Seed-corpus harvesting** (`seed_corpus`): copies realistic inputs from the project's OWN fixtures
  (`fixtures/ testdata/ corpus/ samples/ examples/`) and, optionally, a HackerOne corpus dir — so the
  fuzzer starts from valid inputs instead of random bytes. Deterministic, no network.
- **ASan-stack-hash crash dedup** (`crash_signature` / `CrashDB`): derives a stable signature from
  (normalized error class, top-N stack frames) for ASan / libFuzzer / Atheris crash logs — PID and
  pointer noise stripped so the SAME bug seen across runs collapses to one record. Each unique crash
  is linked to the sink + CWE it maps to and persisted to a JSON DB with observation counts.

## CLI
```bash
afterpatch fuzzorch <repo> --out fuzz-generated --top 5            # auto-gen harnesses for top-5 pre-auth sinks
afterpatch fuzzorch <repo> --top 5 --hackerone /path/to/h1-corpus  # also seed from a HackerOne corpus
afterpatch fuzzorch --dedup-dir crashes/ --crash-db crashes.json   # dedup crash logs by ASan stack hash
```

## Validated live
- `fuzzorch /workspace/zeroday-cloud/targets/vllm --top 3` generated 3 complete harnesses + corpora +
  dicts from vLLM's ranked pre-auth sinks.
- Unit tests cover generation, each grammar dict, fixture-only seed selection, stack-hash dedup
  (two crashes with the same top stack collapse; different stacks don't), CWE linkage, and
  end-to-end orchestrate.

## Honest scope
The generator produces a runnable **stub** aimed at the right entrypoint; for a Python package whose
import path differs from its on-disk path, the one `from … import …` line may need a tweak. It wires
up corpus+dict+ASan-dedup but does not itself launch long fuzz campaigns (that's `fuzz`/native builds
from Shots 1–2). It makes standing up a new coverage-guided target minutes of work instead of hours.
