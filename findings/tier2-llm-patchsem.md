# Tier 2.3 — Patch-semantics inference via a LOCAL LLM (Ollama)

New module `afterpatch/llm.py` + `afterpatch patchsem`. A diff-level pass that asks a **locally-run**
model to classify each candidate security commit — is it security? which CWE? what invariant does
the fix enforce? is the patch complete or does it guard only one call path? — then drives the
variant hunt by the **inferred invariant** (find sibling call sites missing that invariant) instead
of brittle commit-subject regex.

## Integration (as specified)
- **Ollama Python SDK** (`ollama` package) talking to a local Ollama server.
- **Model configurable**: config field `LLMConfig.model` + env `AFTERPATCH_LLM_MODEL`, **default
  `gemma4:e2b`** exactly as specified. Host configurable: `LLMConfig.host` + `AFTERPATCH_LLM_HOST`,
  default `http://localhost:11434`.
- **Graceful fallback** (no hard-fail): `available()` probes the server + checks the model is
  pulled; if the model/tag is absent or the server is unreachable, it logs a clear message and the
  tool falls back to the existing regex/heuristic classifier so the run still completes.
- **`ollama` added to the `[llm]` optional-dependencies extra** in `pyproject.toml` (mirrors
  `[fuzz]`); NOT a core dependency.
- **All local**: prompts/outputs go only to the local Ollama server; no code is sent to any remote API.

## Did it run live? Partially — and here is the honest status.
- The **Ollama SDK installed** (`pip install ollama`) and the **Ollama server runs live on the box**
  (`ollama serve`, API up at `127.0.0.1:11434`, version 0.40.18).
- **A model could NOT be pulled on this box.** `ollama pull` fails because the sandbox resolves
  Ollama's blob CDN (`*.r2.cloudflarestorage.com`) to a non-public IP (`198.18.0.1`) and Ollama
  refuses to follow a redirect to a non-public address:
  `Error: ... redirect target not allowed: ... resolves to non-public 198.18.0.1`.
  This is a network restriction of the environment, not routed around.
- **What was proven live against the running server:** `available()` correctly detects the missing
  model, prints the "falling back to heuristics / pull it with: ollama pull gemma4:e2b" message, and
  `classify()` returns the heuristic verdict (verified: it tags a `pickle.loads` CVE fix as
  security / CWE-502). The `patchsem` CLI ran live on Redis 7.4.2 and classified its CVE commits
  (CVE-2024-46981 etc.) as security via the fallback.
- **What was proven via an injected mock classifier (`chat_fn`):** the full LLM path — prompt
  construction, ```json-fence-tolerant parsing, and extraction of is_security/cwe/invariant/complete
  — plus the invariant-guided variant hunt (a sibling `os.system` call site MISSING the inferred
  `shlex_quote` invariant outranks a guarded one). Unit tests use the mock, so they never need a model.

**Bottom line:** the integration is complete and exercised end-to-end against a live Ollama server;
the only part not run is inference by a real model, because no model could be pulled in this sandbox.
On any box where `ollama pull gemma4:e2b` (or any configured model) succeeds, the LLM arm activates
automatically with zero code change.

## How to pull/run the model
```bash
pip install -e .[llm]            # installs the ollama SDK
curl -fsSL https://ollama.com/install.sh | sh    # or your platform's install
ollama serve &                   # start the local server
ollama pull gemma4:e2b           # or: export AFTERPATCH_LLM_MODEL=gemma3:1b ; ollama pull gemma3:1b
afterpatch patchsem <repo> --variants
```
(If `gemma4:e2b` is not a tag your registry has, set `AFTERPATCH_LLM_MODEL` to one it does; the tool
logs the available models when it can't find the configured one.)

## CLI
```bash
afterpatch patchsem <repo>                 # classify security commits (LLM or heuristic fallback)
afterpatch patchsem <repo> --variants      # also run the invariant-guided variant hunt
afterpatch patchsem <repo> --model gemma3:1b --host http://localhost:11434
```
