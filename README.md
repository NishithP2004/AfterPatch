# patch-intel

A reusable **patch-intelligence + pre-auth reachability** triage tool for vulnerability
research. Given a target repo at a pinned version, it surfaces and ranks candidate
vulnerabilities, **optimized for one win condition: unauthenticated, remotely-reachable
code-execution / SSRF** (the Zero Day Cloud default objective).

Target-agnostic (no per-project hardcoding), static and local only — it never imports,
installs, runs, or network-touches the target beyond cloning it and looking up public
advisories (OSV). It was generalized from a one-off LiteLLM audit and reproduces that
audit's auth-boundary result on any supported repo.

## Why it exists

Modern cloud/AI OSS vulns cluster around a few findable patterns: **incomplete patches**,
**silent security fixes** (fix committed with no CVE), **regressions** (a guard removed by a
later refactor — e.g. regreSSHion), **long-lived unsafe sinks**, and **vulnerable/malicious
dependencies**. The single highest-value filter for a live-hacking competition is
*"is this dangerous code reachable without authentication?"* — which for web targets requires
correctly resolving **dependency wrappers** that enforce auth indirectly (a naive grep
over-counts badly). That reachability resolver is this tool's core.

## Install

Requires Python ≥ 3.10 and `ripgrep` (`rg`) on PATH (fast sink scan; a pure-Python fallback
exists). Multi-language extraction uses tree-sitter grammars pulled in by pip.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .                 # core + tree-sitter grammars (Go/C/Java/Python)
pip install -e '.[semgrep,test]' # optional: offline semgrep sink rules, pytest
```

Optional external taint engines (not pip packages):
- **CodeQL** — drop the bundle at `./.tools/codeql/codeql` or set `CODEQL_BIN`; auto-detected.
- **Joern** — install per upstream docs (stub engine wired).

## Quickstart

```bash
# clone a target at its pinned ref FIRST (the tool never clones for you)
git clone --depth 1 https://github.com/vllm-project/vllm && (cd vllm && git checkout <ref>)

patch-intel scan ./vllm --no-github --taint builtin --out ./pintel-out
#   -> pintel-out/report.md  (human triage)  +  report.json (machine)

# focused sub-analyses:
patch-intel authmap ./vllm                 # pre-auth route surface (Python)
patch-intel langscan ./vllm                # Go/C/Java/Python entrypoints + import graph
patch-intel sigsafety ./openssh            # C signal-handler async-safety (regreSSHion class)
patch-intel sinks ./vllm --limit 50        # dangerous-sink inventory, pre-auth ranked
patch-intel deps ./vllm                    # dependency / supply-chain + OSV known-vulns
patch-intel variants ./vllm                # incomplete-patch / regression findings
```

## Language support matrix

| Language | Entrypoint model | Extractor | Sinks | Notes |
|----------|------------------|-----------|-------|-------|
| **Python** | HTTP routes with **wrapper-aware auth boundary** → pre-auth set | stdlib `ast` (FastAPI/Flask) | os_command, eval/exec, deser, SSTI, SSRF, path-trav, SQL, dynamic-import | Strongest arm; auth resolver is the differentiator |
| **Go** | `http`/mux/gin/echo/chi + **custom routers** (Grafana `RouteRegister` `.Get/.Post`, gorilla-mux-via-variable), **gRPC** `Register*Server`, + `(w,r *http.Request)` handlers; **best-effort per-route auth** | tree-sitter | exec.Command, **scoped** SSTI (`template.*` only), SQL, SSRF, path-trav, unsafe.Pointer; `unmarshal` (yaml/json) demoted to low-sev | Route detection requires a `/`-prefixed path literal for overloaded verbs (`.Get/.Post`); auth is keyword/middleware-driven and approximate |
| **C/C++** | Non-HTTP daemon model: non-static network/parse fns + `main` + **signal handlers** | tree-sitter | system/exec*/popen, strcpy/sprintf/memcpy (+ custom allocators ngx_*/apr_), format-string, scanf, UAF | sigsafety module targets the regreSSHion bug class |
| **Java** | `@*Mapping`/`@Path` routes + servlet `doGet/doPost` + **Coyote/connector `request_parser`** (true pre-auth HTTP entry); **best-effort per-route auth** (Spring Security/JAX-RS annotations) | tree-sitter | **call-syntax** `Runtime.exec(`/`new ProcessBuilder(`, `new ObjectInputStream(`/`.readObject()` deser, SpEL/ScriptEngine, **Context.lookup(** JNDI, reflection, SQL, SSTI | Auth from `@PreAuthorize/@Secured/@RolesAllowed/@PermitAll`; field/web.xml/SecurityConfig-bean gates not resolved |

For route-less C daemons (sshd/nginx), the "externally-reachable entrypoint" is modelled as
**functions that first touch attacker bytes** (recv/read/parse/`ngx_http_*`/`sshbuf_*` …) plus
`main` and installed signal handlers. See `patchintel/langs/c.py` for the exact mapping.

## Pipeline (what `scan` does)

1. **auth-boundary map** (Python) — routes → wrapper-aware **pre-auth** set (`authmap.py`).
2. **corpus** — CVE/advisory → fixing-commit → sink corpus from local git + (optional) GitHub.
3. **multi-language entrypoints + sink inventory** — tree-sitter entrypoints per language +
   ripgrep sink scan, **ranked by proximity to the reachability frontier** (Python pre-auth
   files ∪ other-language entrypoint files).
   - **3b. signal-handler async-safety** (when C present).
4. **incomplete-patch / variant / regression** detection (`patchdiff.py`).
5. **taint / data-flow** — pluggable: builtin AST heuristic | CodeQL | Joern.
6. **dependency / supply-chain** — lockfile resolution, import graph, **OSV** known-vulns,
   typosquat/non-PyPI/install-exec/vendored-sink heuristics, **cross-linked to the pre-auth
   frontier** so a vulnerable dep imported by an unauthenticated handler ranks highest.

## Output format

`report.md` — triage-ordered: target header, **Top candidates** table (score, signals,
sink+CWE, file:line, code), **pre-auth route surface**, variant/regression findings,
**signal-handler async-safety** table (C), and the **dependency / supply-chain** section
(suspicious packages; OSV vulns ranked by pre-auth reachability; phantom imports).

`report.json` — the same data machine-readable: `target`, `auth_meta`, `pre_auth_routes`,
`candidates`, `variant_findings`, `taint_paths`, `languages`, `signal_safety`, `dependencies`
(incl. `vulnerable_packages_ranked`), `corpus`.

Candidate scoring (higher = look first): base sink weight (RCE > deser > SSTI > SSRF > …)
`+60` in a reachability-frontier file, `+15` plugin/callback hint, plus signal boosts for a
taint path and a variant/incomplete-patch match.

## CLI reference

| Command | Purpose | Key flags |
|---------|---------|-----------|
| `scan` | full pipeline → report.md + report.json | `--out`, `--taint {auto,builtin,codeql,joern}`, `--enable-codeql`, `--subdir`, `--no-github`, `--no-deps`, `--no-osv`, `--no-sigsafety`, `--limit` |
| `authmap` | pre-auth route map | `--json`, `--all`, `--framework`, `--auth-pattern`, `--no-autodetect` |
| `langscan` | multi-language entrypoints + import graph | `--lang {python,go,c,java}` |
| `sigsafety` | C signal-handler async-safety | `--limit` |
| `sinks` | dangerous-sink inventory | `--subdir`, `--limit` |
| `corpus` | CVE→commit→sink corpus | `--max-commits`, `--no-github` |
| `variants` | incomplete-patch / regression findings | `--max-commits`, `--no-github` |
| `deps` | dependency / supply-chain + OSV + EPSS/KEV composite rank | `--no-osv` |
| `histsweep` | commit-history variant sweep (silent-fix / incomplete-patch / un-backported variant / reintroduced-invariant) over FULL security-fix history | `--max-commits`, `--no-github`, `--limit`, `--target` |
| `intel` | EPSS (FIRST) + CISA-KEV exploit-likelihood for CVEs; HexBrain open-data discovery narratives per weakness class | `--cve`, `--hexbrain-class`, `--limit`, `--offline` |
| `fuzz` | Atheris coverage-guided fuzz of the default 0-auth request path (httptools/h11/python-multipart/starlette) | `--list`, `--max-total-time`, `--runs`, `--libfuzzer-arg` |
| `fuzz` (native) | NATIVE coverage-guided fuzzers for the pre-auth C/Rust parse surface Atheris can't reach — llhttp (libFuzzer+ASan+UBSan) and jiter (cargo-fuzz+ASan) — via `tests/fuzz/native/build_{llhttp,jiter}.sh` | see `tests/fuzz/native/README.md` |
| `fuzz` (pydantic) | Embedded-CPython cargo-fuzz of pydantic-core's VALIDATION logic (ASan on the Rust validators) via `tests/fuzz/native/build_pydantic_validate.sh` | needs `python3.13-dev` |
| `harness` | localhost dynamic-validation: pull+run an OFFICIAL image (rootless podman), benign-canary probe a route unauthenticated | `--image`, `--container-port`, `--route`, `--verb`, `--env`, `--confirm-local-only` (default-OFF) |
| `bindiff` | Ghidra-headless function-hash BinDiff of a patched vs unpatched binary to localize a silent fix | `--old`, `--new`, `--ghidra-home`, `--out-dir`, `--limit` |

## Limitations (read before trusting a result)

- **Static only.** A candidate is a *lead*, not a proven vuln. Confirm reachability and build
  a PoC against a local, pinned instance before any disclosure. See the harness design in the
  report and `harness.py` (refuses non-localhost by default).
- **Python auth model** recognizes dependency/decorator auth by name + `Depends()`/`Security()`
  closure. **App-level middleware auth and custom JWT `Depends` it doesn't name-match are not
  understood**, so the pre-auth count can be *inflated* on apps that auth globally (e.g. Airflow
  provider worker APIs). Treat the pre-auth list as a review surface, not ground truth.
- **Go/Java now have a *best-effort* per-route auth model**, so each entrypoint carries a
  tri-state `reachable_unauth` (surfaced in `langscan` as `auth: {unknown, gated, open}`):
  - **Java** reads method/class **annotations** — `@PreAuthorize/@PostAuthorize/@Secured/
    @RolesAllowed/@DenyAll/@RequiresAuthentication` → *gated*; `@PermitAll/@AnonymousAllowed`
    and Coyote `request_parser` entrypoints → *open* (genuinely pre-auth). **Not resolved:**
    filter-chains in `web.xml` `<security-constraint>`, `HttpSecurity` config beans, and
    programmatic/field-level checks — those routes stay `unknown`.
  - **Go** scans the route-registration call, its router/group receiver, and (for bare
    handlers) the function body for **auth middleware / auth-check tokens** (`authMiddleware`,
    `requireAuth`, `authenticate`, `jwtVerify`, Grafana's `reqSignedIn/reqGrafanaAdmin/…`).
    A match → *gated*; no signal → *unknown*. This is **keyword-driven and approximate**: a
    middleware applied group-wide at a parent router, or an auth check in a called helper, can
    be missed, so `unknown` ≠ proven pre-auth. Treat `unknown` as a review surface.
- **Custom routers / gRPC are best-effort.** Grafana `RouteRegister` and gorilla-mux-via-
  variable are caught via `.Get/.Post`-with-`/`-path heuristics; wholly custom DSLs and
  reflection-registered routes are missed. gRPC services are detected at `Register*Server`
  call sites but per-method auth (unary interceptors) is **not** modelled (`unknown`).
- **C entrypoint heuristic is coarse** (token-substring), so it over-flags on compute-heavy C
  codebases (e.g. vLLM `csrc/`, Fluent Bit kernels). The signal-safety module is precise; the
  generic C entrypoint set is a filter, not a verdict.
- **Sink regexes miss non-libc memory bugs** — custom allocators are partially covered; pure
  pointer-arithmetic off-by-ones (nginx `*dst++`) and logic flaws (PHP-CGI argv injection) are
  not expressible as a line regex. The entrypoint model still points you at the right file.
- **Dependency reachability is first-order** (direct import by a pre-auth file). Transitive
  module-graph closure is future work.
- **Commit-history sweep (`histsweep`)** matches security-shaped commit *subjects*; projects that
  record fixes elsewhere (nginx `CHANGES`, terse subjects) are under-covered, and the
  `reachable_unauth` frontier tag over-claims on C (e.g. Fluent Bit `in_exec` is config-by-design,
  not attacker input — flagged as a known false-lead source). `guard_removed` on generic tokens is
  low-precision refactor noise. Needs full history (`git fetch --unshallow`); shallow clones yield 0.
- **Fuzzing (`fuzz`)** has two layers. The in-process `fuzz` subcommand instruments Python only
  (Atheris); `httptools`/llhttp is a C extension so that harness runs **blind**. The real native
  surface is now covered by `tests/fuzz/native/`: **llhttp** (C HTTP parser under httptools) built
  with `clang -fsanitize=fuzzer,address,undefined`, and **jiter 0.11.1** (Rust JSON parser under
  pydantic-core) via `cargo fuzz` (nightly) + ASan. Both ran clean (~28M execs, 0 crashes; see
  `findings/fuzz-native.md`). pydantic-core's **validation logic** is also now fuzzed via an
  embedded-CPython cargo-fuzz target (`tests/fuzz/native/pydantic-validate`, pydantic-core 2.41.5
  built under ASan + pyo3 auto-initialize; ~5.3M execs, 0 crashes; `findings/fuzz-pydantic-validate.md`)
  — so the FastAPI pre-auth path is fuzz-covered end to end (HTTP framing, JSON parse, body
  validation). **Still not fuzzed:** the non-wire `validate_python` path and alternative schema
  shapes; the httptools Cython glue. (Embedded link needs a shared `libpython`, e.g. `python3.13-dev`.)
- **Dynamic harness (`harness`)** is **default-OFF, localhost-only, benign-probe-only**. It decides
  *pre-auth reachability of an endpoint* (HTTP not in {401,403}), **never** code execution. Uses
  rootless podman (verified working on-box). See `findings/harness-usage.md`.
- **BinDiff (`bindiff`)** needs Ghidra + a recent JDK (12.2 rejects JDK 21; **JDK 25** works) and
  uses a **Java** export script (Ghidra 12.x `.py` needs PyGhidra, not provisioned). Mnemonic-hash
  diffing of independently-compiled binaries has baseline add/remove churn; the same-name changed
  set is the signal. It **localizes** a fix; it does not prove reachability — manual RE/fuzzing next.
  Re-aimed at a pre-auth DB protocol fix (Redis 7.4.2→7.4.3, CVE-2025-21605): the pipeline localized
  the fixed pre-auth function `checkClientOutputBufferLimits`, but that CVE is a DoS, not RCE (NO-GO
  vs the ZDC bar). See `findings/bindiff-preauth-db.md`.
- **Exploit-likelihood (`intel`)** EPSS+KEV and HexBrain use OPEN endpoints only (no API key); they
  degrade to empty/zero offline. HexBrain keyed `/api/v1/*` tools are intentionally NOT called.
- **OSV lookups and GitHub advisories need network**; run `--no-osv`/`--no-github` offline.

## Tests

```bash
PYTHONPATH=. python3 -m pytest -q      # authmap, smoke, deps, per-language, sigsafety, crosslink
```
