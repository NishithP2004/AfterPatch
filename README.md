# patch-intel

A reusable **patch-intelligence + pre-auth reachability** triage tool for vulnerability
research. Given a target repo at a pinned version, it surfaces and ranks candidate
vulnerabilities, **optimized for the Zero Day Cloud win condition: unauthenticated,
remotely-reachable code-execution / SSRF.**

It is target-agnostic — no per-project hardcoding. It was generalized from a one-off
LiteLLM audit and reproduces that audit's auth-boundary result on any supported repo.

## Why it exists

Modern cloud/AI OSS vulns cluster around a few findable patterns: **incomplete patches**,
**silent security fixes** (fix committed with no CVE), **regressions** (a guard removed by a
later refactor — e.g. regreSSHion), and **long-lived unsafe sinks**. The single highest-value
filter for a live-hacking competition is *"is this dangerous sink reachable without
authentication?"* — which requires correctly resolving **dependency wrappers** that enforce
auth indirectly (a naive grep over-counts badly). That resolver is this tool's core.

## Architecture

```
patchintel/
  config.py        # auth name patterns, HTTP verbs, helpers
  routes/          # PLUGGABLE route extractors (AST-based, no runtime import of target)
    base.py        #   RouteRecord + shared AST helpers + extractor registry
    fastapi_extractor.py   # FastAPI/Starlette: decorators, add_api_route, Depends,
                           #   router prefix + router-level dependencies
    flask_extractor.py     # Flask: route decorators + auth decorators
  authmap.py       # [CORE] wrapper-aware auth-boundary mapper -> pre-auth route set
  sinks.py         # dangerous-sink inventory (ripgrep; optional offline Semgrep) + ranking
  corpus.py        # CVE/advisory -> fixing-commit -> sink corpus (git log + GH advisories)
  patchdiff.py     # incomplete-patch / regression / sibling-call-site variant detector
  taint.py         # PLUGGABLE taint engine: CodeQL | Joern | builtin heuristic
  report.py        # ranked report (markdown + JSON) + dynamic-harness design
  harness.py       # safe dynamic-validation harness stub (localhost-only, refuses by default)
  cli.py           # `patch-intel` CLI
  rules/python-sinks.yml   # vendored OFFLINE Semgrep ruleset (works with no network)
tests/
  test_authmap.py  # unit test: wrapper resolution on a synthetic FastAPI app
  test_smoke.py    # end-to-end: reproduces the LiteLLM auth-boundary + candidates
```

### The core: wrapper-aware auth-boundary mapper (`authmap.py`)
1. Index every function in the repo → its `Depends()`/`Security()` targets + auth decorators + body calls.
2. Seed an **auth-enforcing** set from name patterns (`user_api_key_auth`, `*require*auth*`,
   `*admin*`, …) plus auto-detection (the `Depends` target used by the most routes).
3. **Fixpoint over dependency edges only** (not arbitrary body-call transitivity, which would
   mark the whole repo as authed): a function is auth-enforcing if seeded, if any `Depends`
   target is auth-enforcing, or if it directly calls a seed auth primitive. This is what
   correctly classifies wrappers like `archive_writer`, `write_admin`, `read_admin`,
   `_enterprise_license_required` (all `Depends(user_api_key_auth)` under the hood) as authed.
4. A route is **PRE-AUTH** iff none of its effective deps (handler signature + route-level +
   router-level, keyed per-file to avoid cross-file leakage) is auth-enforcing.

### Taint engines (`taint.py`, pluggable)
- **CodeQL** (wired, highest fidelity): builds a DB + runs `python-security-extended.qls`;
  results in a pre-auth file are marked high-confidence. Validated end-to-end
  (detects `py/command-line-injection` request→`os.system`).
- **Joern/CPG**: clean plug-in point (interface stubbed; see setup below).
- **builtin-heuristic** (always ships working, zero deps): intraprocedural AST check —
  does a request-derived value reach a dangerous sink's args inside a pre-auth handler?

### Dependency / supply-chain arm (`deps.py`)
Static & local only — **never installs or runs a target dependency.**
1. **Tree resolution:** parses declared deps (`requirements*.txt`, `pyproject.toml` incl.
   optional-deps / dependency-groups / build-system, `setup.cfg`, poetry) and resolves the
   full transitive tree from lockfiles (`uv.lock`, `poetry.lock`, `Pipfile.lock`), tagging
   direct vs transitive and the source (registry / git / url / path).
2. **Import graph:** AST-maps the top-level modules the code actually imports, links them to
   distributions, and flags **declared-but-unused** deps and **phantom/undeclared imports**
   (a confusable-import supply-chain smell).
3. **Known-vuln matching:** queries **OSV** (`api.osv.dev` batch + per-vuln enrichment) for
   each resolved package@version → CVE/GHSA id, severity, fixed version. Degrades to a
   documented offline stub (or run `pip-audit`) when there is no network.
4. **Supply-chain heuristics:** typosquat / confusable names (edit-distance vs a popular-pkg
   list), install-time code execution (`setup.py` exec/os.system/custom cmdclass),
   non-PyPI / VCS / URL sources, and the existing **sink scanner run over any vendored/bundled
   dependency source** present in the tree ("vulnerable code seeping in via a dep").
5. **Fusion:** a sink inside vendored dependency code becomes a ranked candidate with a
   `SUPPLY-CHAIN(vendored-dep)` signal, and a dependency section is emitted in report.md/json.

Tooling note: `uv` and the OSV HTTP API are used when present; `pip-audit`/`pipdeptree` are
optional. No tool is required — lockfiles are parsed natively and OSV degrades gracefully.

## Install

Core (modules 1–4 + builtin taint) needs only **Python 3.10+** and **ripgrep** on PATH.

```bash
pip install -r requirements.txt    # optional: semgrep (offline rules), httpx (harness)
```

Optional taint engines (external tools, not pip):
```bash
# CodeQL (recommended): download the bundle and point the tool at it
curl -L https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz \
  | tar xz -C ./.tools        # -> ./.tools/codeql/codeql   (auto-detected)
# or: export CODEQL_BIN=/path/to/codeql

# Joern (alternative)
curl -L https://github.com/joernio/joern/releases/latest/download/joern-install.sh | bash
```

## Usage

```bash
export PYTHONPATH=.            # or `pip install -e .`

# 1. Clone the target at the pinned version
git clone https://github.com/OWNER/REPO /tmp/REPO && git -C /tmp/REPO checkout vX.Y.Z

# 2. Full pipeline -> report.md + report.json
python3 -m patchintel scan /tmp/REPO --subdir SERVER_PKG --out pintel-out

#    with real CodeQL data-flow (slower; builds a DB):
python3 -m patchintel scan /tmp/REPO --subdir SERVER_PKG --out pintel-out \
        --taint codeql --enable-codeql
```

Individual stages:
```bash
python3 -m patchintel authmap  /tmp/REPO            # pre-auth route set (+ --all, --json)
python3 -m patchintel corpus   /tmp/REPO            # CVE/advisory -> commit -> sink (JSON)
python3 -m patchintel sinks    /tmp/REPO --subdir SERVER_PKG
python3 -m patchintel variants /tmp/REPO --subdir SERVER_PKG
python3 -m patchintel deps     /tmp/REPO            # dependency tree + supply-chain (+ --no-osv offline)
```

The full `scan` runs the dependency arm automatically (disable with `--no-deps`, or
`--no-osv` to skip the network vuln lookup).

Useful flags: `--framework fastapi|flask` (force extractor), `--auth-pattern REGEX`
(add/override auth names), `--no-autodetect`, `--no-github` (offline corpus),
`--max-commits N`.

## Tests

```bash
export PYTHONPATH=.
python3 tests/test_authmap.py     # synthetic wrapper-resolution unit test
python3 tests/test_smoke.py       # end-to-end against the cloned LiteLLM repo
python3 tests/test_deps.py        # synthetic supply-chain detections (typosquat/install-exec/vuln/vendored)
```

The smoke test asserts the generalized tool reproduces the earlier manual LiteLLM
audit: wrappers resolved (`archive_writer`/`write_admin`/`read_admin` → authed),
`/skill-hub/skills/upload`, `roi-calculator/connections/test`, `/chat/completions`,
`/organization/delete` are **authed**, while `/health/readiness` and `/public/model_hub`
are **pre-auth**.

## Scope & safety

All analysis is **static and local**. The dynamic-validation harness (`harness.py`) is a
safe stub: it builds a candidate request but **refuses to send** unless explicitly pointed
at `localhost` with a confirm flag. Never point this tool's dynamic layer at a third-party
or production system; use the target's official local Docker/Compose.

## Known limitations (see the plan for the roadmap)
- Route extraction is AST-based and intra-file for router prefixes; cross-file
  `include_router(prefix=...)` nesting is not fully resolved (affects displayed paths,
  not auth classification).
- The git-history corpus arm depends on commit-message quality (the "silent fix" problem);
  the GitHub Security Advisories arm compensates.
- The builtin taint engine is intraprocedural; use CodeQL/Joern for inter-procedural paths.
