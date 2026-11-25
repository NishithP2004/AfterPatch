# Commit-history variant sweep — ranked candidates & honest go/no-go

**What this is:** the patch-intel variant/incomplete-patch/regression detector
(`patchdiff.py` + `corpus.py`) run across each target's **full security-fix history** (not a
single release checkout), via `patchintel histsweep`. Classes surfaced: `silent_fix`,
`incomplete_patch`, `unbackported_variant`, `reintroduced_invariant` (the regreSSHion class).
Ranked by (a) default pre-auth reachability and (b) closeness to a confirmed prior unauth RCE.

**Date:** 2026-11-25 (box). **Scope:** STATIC/LOCAL — git history + source only; no live systems,
no exploitation. **Everything below is UNVERIFIED unless explicitly marked backtest-confirmed.**

## Method notes / honesty
- `corpus.from_git` scans the FULL commit log for security-shaped subjects, then caps the
  expensive per-commit diff parse at `--max-commits` (250 here). This reaches old fixes in big
  repos (Airflow ~43k commits → 205 security commits found; was 2 before the fix).
- A candidate is a **triage lead**, not a bug. `reachable_unauth="pre-auth-reachable"` is a
  *best-effort* frontier tag (file holds a non-auth-gated entrypoint) and over-claims on C.

## Per-target results

| Target | Sec-commits | Candidates | Pre-auth + RCE-class | Verdict vs 0-click unauth RCE |
|--------|-------------|-----------|----------------------|-------------------------------|
| Airflow | 205 | 151 | 0 | **NO-GO** |
| vLLM | 139 | 74 | 0 | **NO-GO** |
| Tomcat | 250 | 54 | 0 | **NO-GO** |
| Fluent Bit | 38 | 22 | 13 (all false leads) | **NO-GO** (frontier FP) |
| Redis | 78 | 17 | 0 | **NO-GO** (right class, HEAD patched) |
| OpenSSH | 71 | 26 | 0 | **NO-GO** (regreSSHion-class validation) |
| Nginx | 8 | 0 | 0 | **NO-GO** (tool gap: nginx commit style) |
| Grafana | 0 | 0 | 0 | **not run** (clone still shallow) |

### Airflow — NO-GO
Top `silent_fix`/`unbackported_variant` are `os_command` in `airflow/bin/cli.py`,
`kt_renewer.py`, `security_util.py` and a test pytest-plugin. All `reach=unknown` — these are CLI
/ Kerberos-renewer utilities, **not request-reachable** web paths. No pre-auth web sink surfaced.

### vLLM — NO-GO
Top `silent_fix`/`incomplete_patch` are `code_eval` in `vllm/tool_parsers/muse_tool_parser.py`
and in the repo's own `tools/check_pickle_imports.py` (a security *linter*, not a sink). The tool
parser runs on *model output* on an authenticated inference path. Consistent with the earlier
dedicated vLLM findings (collective_rpc, ZMQ/pickle) — all NO-GO for the unauth bar.

### Tomcat — NO-GO
Top `silent_fix` are `code_eval` in `catalina/filters/*` (CsrfPreventionFilter, RequestFilter,
FilterBase). `reach=unknown`; these are filter/regex paths, not `Runtime.exec`/deserialization
reaching attacker input. 7 `reintroduced_invariant` are low-precision generic-token hits.

### Fluent Bit — NO-GO (and a tool-precision finding)
13 "pre-auth + os_command" candidates look hot but are **false leads**: every one is in an INPUT
PLUGIN (`in_exec`, `in_cpu`, `in_thermal`, `filter_kubernetes/kube_meta`). `in_exec` runs an
operator-**configured** command *by design* — not attacker-controlled input — and the "related
fix" is a **test** commit (`d4d779a` "tests: integration…"). The `pre-auth-reachable` tag is a
false positive of the C frontier heuristic (it marks any file with a collect/entry-like function).
**Tool gap recorded:** the C frontier needs a real taint boundary (operator-config vs network
input) before its "pre-auth" tag is trustworthy.

### Redis — NO-GO (right class, HEAD patched)
17 `reintroduced_invariant` = `sig_unsafe` in `src/server.c` signal handlers. This is the correct
regreSSHion-class signal, but HEAD is current/patched and these handlers' async-safety is not a
live unauth-RCE. A lead for *watching* future regressions, not a bug today.

### OpenSSH — NO-GO, but **backtest-confirmed detector validation**
The sweep re-finds the regreSSHion class: `sig_unsafe` handler→async-unsafe paths, and the git
pickaxe flags the historical guard-removal commits. Separately confirmed in the dedicated backtest
that the detector flags the `DO_LOG_SAFE_IN_SIGHAND` removal lineage (`752250c`). HEAD is patched
(≥9.8p1), so NO live bug — this is **validation that the `reintroduced_invariant` arm works**.
`guard_removed` on generic tokens (`validate_`/`verify_`) is low-precision (refactor noise).

### Nginx — NO-GO (tool gap)
Full history, but only 8 commits match the security-subject regex (nginx records security in its
`CHANGES` file and terse commit subjects, not "fix/security/CVE" messages), so nothing sink-touching
ranked. **Tool gap:** nginx-style projects need a `CHANGES`/advisory-driven corpus source, not just
commit-message matching.

### Grafana — not run with history
The Grafana clone is still **shallow (depth 1)**; only airflow/vLLM/Fluent Bit/Tomcat were
unshallowed this run. Running the sweep needs `git fetch --unshallow` first. (Grafana's Go routes
were already assessed statically in `go-java-targets.md` — NO-GO.)

## Overall verdict
The history sweep now works end-to-end over full history, ranks candidates, and its
`reintroduced_invariant` arm is backtest-validated on the regreSSHion class. **It did NOT surface a
credible 0-click unauthenticated RCE** on any eligible target: the strongest-looking hits (Fluent
Bit `in_exec`) are config-by-design + a test-commit relation (false leads), and the rest are either
not request-reachable (Airflow/vLLM/Tomcat) or the right class on an already-patched HEAD
(Redis/OpenSSH). Honest recommendation for Dec-1: nothing here is worth exploit-dev as-is; the
highest-value next steps are a native llhttp/pydantic-core fuzzer (see `fuzz-fastapi.md`) and
pointing `bindiff` at a *pre-auth* DB protocol fix (see `bindiff-redis.md`).

## Reproduce
```bash
cd patch-intel && . .venv/bin/activate && export PYTHONPATH=.
python -m patchintel.cli histsweep /workspace/zeroday-cloud/targets/airflow --no-github --max-commits 250
# (targets: targets/{airflow,vllm,fluent-bit,tomcat,redis}; backtests/{nginx,openssh,php-src})
```
