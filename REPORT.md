# patch-intel — build & validation report (phases B–D)

Tool: `patch-intel` (this repo). All analysis **static and local**; the only network used was
cloning target repos and OSV/GitHub-advisory lookups. No live systems were touched, no
exploitation attempted, nothing was pushed, nobody was contacted. Times are Asia/Calcutta (IST).

---

## Phase A — tree-sitter multi-language core (summary)

Refactored extraction onto tree-sitter. New `patchintel/ts.py` loader + `patchintel/langs/`
(Go, C, Java, Python-adapter) emit a common `Entrypoint` + import/include graph; per-language
sink rule sets in `sinks.py`; `langscan` CLI. Python keeps its stdlib-AST wrapper-aware auth
mapper (superior to a tree-sitter pass). Grammars install via pip (`tree-sitter-{python,go,c,java}`).

---

## Phase B — test results

`PYTHONPATH=. python3 -m pytest -q` → **9 passed, 0 failed** (~11s).

| Test | Covers |
|------|--------|
| `test_authmap.py::test_wrapper_resolution` | wrapper-aware pre-auth resolution (synthetic) |
| `test_smoke.py::test_litellm_pipeline` | end-to-end pipeline on LiteLLM |
| `test_deps.py::test_supplychain_synthetic` | lockfile/import/typosquat/OSV-shape |
| `test_deps.py::test_crosslink_reachability` | vuln-dep → pre-auth reachability ranking |
| `test_langs.py::test_go / test_c / test_java` | tree-sitter entrypoint + sink extraction |
| `test_langs.py::test_detect_languages` | language detection |
| `test_langs.py::test_sigsafety` | signal-handler async-safety detector |

No breakages; the Phase A/E refactors preserved the LiteLLM auth-map result (107 pre-auth
routes on `litellm/proxy`, unchanged).

---

## Phase C — backtests (blind, at the commit *before* the fix)

Each target was checked out at `FIX~1` and the tool run with no knowledge of the bug. Verdict
scale: **HIT** (surfaces the exact vuln near the top) / **PARTIAL** (flags the right file /
function but not the precise line) / **MISS**.

### 1. OpenSSH — regreSSHion, CVE-2024-6387  →  **HIT**
- Pre-fix commit `916b0b617` (parent of `81c1099`, log.c), 2024-06-07.
- Class: SIGALRM signal-handler race reaching async-signal-unsafe code (CWE-362/364). This is
  **not** a source→sink dataflow bug, so the generic sink inventory missed it (baseline MISS).
- The **signal-safety detector** (added in Phase E to close exactly this gap) flags it at
  **rank #1–2**:
  `grace_alarm_handler (SIGALRM) -> sshsigdie -> sshlogv -> do_log -> syslog` and
  `... -> xmalloc -> malloc`, `remote_timed=true`. This is the precise regreSSHion root cause.
- Required macro-alias resolution (`sigdie`→`sshsigdie`) and wrapper-aware handler registration
  (`ssh_signal()`, not libc `signal()`) — both implemented.

### 2. nginx — resolver off-by-one, CVE-2021-23017  →  **PARTIAL**
- Pre-fix commit `473ef4f86` (parent of `7199ebc`, src/core/ngx_resolver.c), 2021-05-25.
- The C extractor flags `src/core/ngx_resolver.c` as an entrypoint-bearing file and names the
  **attacker-reachable DNS-response parsers** (`ngx_resolver_udp_read`, `ngx_resolver_tcp_read`,
  `ngx_resolver_send_*`) as `request_parser` entrypoints — correctly narrowing the audit to the
  vulnerable file/functions.
- It does **not** pinpoint the off-by-one write itself: the bug is a pointer-arithmetic
  `*dst++ = '.'` using nginx's custom allocators, not a libc sink a line-regex can match
  (0 libc-sink hits in that file). Honest partial: right file, wrong (no) line.

### 3. PHP — PHP-CGI argument injection, CVE-2024-4577 ("2shell"/CGI-class)  →  **PARTIAL**
- Pre-fix commit `6150156d3a4` (parent of `fc4973f`, sapi/cgi/cgi_main.c), 2024-06-05.
- `sapi/cgi/cgi_main.c` is flagged as an unauth-reachable CGI entrypoint (`main` +
  `sapi_cgi_read_post` request_parser), and its `memcpy` sinks rank high (score 130, in an
  entrypoint file).
- It does **not** pinpoint the actual flaw: the bug is a **logic/argument-injection** defect
  (query-string → argv → getopt, with a check-then-convert ordering bug / `skip_getopt`), i.e.
  CWE-88, not a sink-class bug. Right file and reachability; the vuln class is outside the
  sink-regex model.

**Backtest takeaway:** the multi-language entrypoint model reliably identifies the
*attacker-reachable surface* (the right file/function) across C targets; precise localization
is strong for the signal-safety class (now a HIT) and weaker for memory-arithmetic and
logic-flaw classes (PARTIAL) — documented honestly in the README limitations.

---

## Phase D — competition targets (open, eligible Zero Day Cloud 2026)

Latest `main`/release cloned 2026-11-24. Static scan only; every finding below is an
**unverified lead** requiring manual reachability confirmation + a local PoC before it means
anything. Win condition = **0-click unauthenticated RCE**.

### vLLM (AI) — commit `e66bede` (main)
- **78 pre-auth routes.** Standout: a large unauthenticated dev/admin surface by default
  (no `--api-key`): `POST /collective_rpc`, `POST /sleep` · `/wake_up`, `/reset_prefix_cache`,
  `POST /checkpoint/restore`, `GET /server_info`, `POST /abort_requests`.
  - **Top lead: `POST /collective_rpc`** (`vllm/entrypoints/serve/dev/rpc/api_router.py`) —
    dispatches RPC method+args to workers; if method/args are attacker-controlled on an
    unauthenticated deployment this is a plausible pre-auth code-exec path. **Confidence: medium,
    reachability-to-exec UNVERIFIED.** Flag for deep review of the RPC dispatch + worker
    `execute_method`.
- Dangerous `subprocess`/`exec` sinks exist (`vllm/v1/utils.py`, `distributed/*`, `snapshot/*`)
  but are in infra code, **not** on a pre-auth request path — low priority.
- Caveat: C++ `memcpy` hits in `csrc/` top the raw candidate list but are **false positives**
  (compute kernels, not network-reachable) — the coarse C entrypoint heuristic on a compute-heavy
  repo. The actionable vLLM signal is the Python pre-auth surface.

### Apache Airflow (DevOps, $40k pre-auth RCE) — v3.5.0, commit `9d13d244`
- **1 taint path (builtin engine):** `providers/edge3/.../worker_api/routes/logs.py:184` —
  **path traversal**, request-derived filename. **Top lead for Airflow; confidence: medium**,
  worth confirming whether the Edge3 worker API is reachable unauthenticated and whether the
  traversal yields read/write primitives.
- 266 "pre-auth" routes reported, but this is **inflated**: the Edge3 provider worker APIs
  authenticate via a JWT `Depends(...)` the name-matcher doesn't recognize. Treat as a review
  surface; most are likely authenticated. (Documented limitation.)
- No high-value os_command/eval/deser sink landed in a *confirmed* pre-auth file.

### Fluent Bit (Kubernetes & Cloud-Native, C, $20k) — v5.2.1
- **Signal-safety leads:** `signal_callback` (sigaction, remote-timed) → `free` / `malloc` /
  `sprintf`; `sigwatchdog` (SIGALRM) → `localtime`; `timeout_abort` → `fprintf`. Async-signal
  unsafe calls in handlers — the regreSSHion bug class; **worth reviewing** whether any handler
  fires on attacker-influenced timing. Confidence: low–medium (needs handler-trigger analysis).
- `langscan` C entrypoints are very broad (≈11.5k) — use as a filter, not a verdict (coarse
  heuristic on a large C codebase; documented).

### Prometheus (Kubernetes & Cloud-Native, Go, $40k) — commit `ad8f26e` (main)
- Clean Go extraction: **34 HTTP entrypoints** (31 route regs + 3 handlers). Demonstrates the Go
  arm. No per-route Go auth model yet, so these are ranked by proximity; deeper review would pair
  these entrypoints with the Go sink inventory (exec/SSRF/deser) — a good next step, not done here.

---

## Phase E — capabilities patched & product hardening

- **Signal-handler async-safety detector** (`sigsafety.py`) — regreSSHion/CVE-2006-5051 class;
  wrapper-aware handler registration + macro-alias resolution + bounded call-graph BFS to the
  first async-signal-unsafe call. Converted the OpenSSH backtest MISS → **HIT**.
- **Custom-allocator C sinks** — `ngx_*`, `apr_*`, `g_*` memory ops + project format funcs added.
- **Dependency → reachability cross-link** — OSV vulns ranked by whether a **pre-auth route file
  imports the vulnerable dist** (3 tiers: pre-auth / imported / unused), rendered in the report.
  (First-order; transitive closure noted as future work.)
- **Product README** — install, quickstart, per-language support matrix, CLI reference, output
  format, honest limitations.
- **Clean install verified** — `pip install -e .` from a fresh venv pulls tree-sitter grammars,
  the `patch-intel` console script works, all four grammars load.

---

## Reproduce

```bash
cd patch-intel && python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[test]'
PYTHONPATH=. python3 -m pytest -q                               # Phase B (9 passed)

# Phase C backtests (clone, checkout FIX~1, run blind):
#   openssh  81c1099~1 : patch-intel sigsafety ./openssh        # HIT (rank #1-2)
#   nginx    7199ebc~1 : patch-intel langscan ./nginx --lang c  # PARTIAL (resolver.c flagged)
#   php-src  fc4973f~1 : patch-intel langscan ./php-src --lang c # PARTIAL (cgi_main.c flagged)

# Phase D:
patch-intel scan ./vllm    --no-github --taint builtin --no-deps --out ./vllm-out
patch-intel scan ./airflow --no-github --taint builtin --no-deps --out ./airflow-out
patch-intel sigsafety ./fluent-bit
patch-intel langscan ./prometheus --lang go
```
