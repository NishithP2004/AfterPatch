# Zero Day Cloud 2026 — Python-target sweep for pre-auth RCE

Static/local source review only. No servers started, no exploitation, nothing pushed/contacted.
Notes committed locally. Repos under `/workspace/zeroday-cloud/targets`.

## 1. Target enumeration (authoritative) + selection

Cross-checked plan.md against the official repo `wiz-sec-public/zeroday-cloud-2026` target dirs
(fetched from my box's network — the user's computer is offline). The full official list (25):

`apache-airflow, apache2, containerd, docker, envoy, fastapi, firecracker, fluentbit, grafana,
gvisor, kubernetes, litellm, mariadb, nextjs, nginx, nvidia-container-toolkit, postgresql,
prometheus, react, redis, springboot, tomcat, ubuntu-kernel, vllm, wordpress`

**Primarily-Python targets: exactly four** — `litellm`, `vllm`, `apache-airflow`, `fastapi`.
- `litellm` ($40k, unauth RCE) — already audited (Task 2): RCE surface is post-auth → fails unauth bar.
- `vllm` — already audited: dev-gated /collective_rpc + IPC-local ZMQ pickle → fails unauth bar.
- `apache-airflow` ($40k, unauth RCE) — already audited: Edge3 traversal is auth-gated + off by default.
- `fastapi` ($40k, unauth RCE) — **the only uncovered Python target; selected and scanned below.**

**Skipped as NOT in-scope:** Ray, Gradio, Triton, MLflow, LangChain (the user floated these, but
none appear on the official 2026 list — not eligible, not scanned). No eligible Python target skipped.

## 2. FastAPI target — scan

### What the target actually is (official `fastapi/README.md` + Dockerfile)
- Objective: "unauthenticated RCE through the **normal FastAPI stack** on HTTP :8000", `/flag.sh fastapi`.
- Eligible: **FastAPI, Uvicorn, Starlette, Pydantic, and their default request/response path.**
- Dockerfile: `pip install --upgrade "fastapi[standard]"` (UNPINNED → latest at build) running `fastapi run`.
- App (`app.py`): a trivial 3-endpoint demo — `GET /`, `GET /items/{item_id}` (int coercion),
  `POST /echo` (Pydantic `Message{text:str}`). **No application auth, no app-level sink.**
=> The win condition is a **0-day in the framework request-parsing internals**, not an app route→sink bug.

### Versions scanned (cloned latest, 2026-11-24)
FastAPI `0.165.0`; Starlette `63d868e`; python-multipart `c725db3`; Uvicorn `27ec37f`; Pydantic `2b555b7`
(pydantic-core is a separate **Rust** crate — see tool gap).

### Results (patch-intel authmap + sinks across all 5 eligible repos)
| repo | routes/pre-auth | hi-value sinks (non-test) | verdict |
|------|-----------------|---------------------------|---------|
| fastapi 0.165.0 | 466 / 440 | 2 (optional ujson/orjson `import_module`, fixed names) | all 440 pre-auth are in `docs_src/` doc examples; **0 routes in the shippable `fastapi/` package** — pure scan artifact |
| starlette | 0 / 0 | 0 | no exec sink in request path |
| python-multipart | 0 / 0 | 1 (`noxfile.py` build script) | parser risk is DoS/ReDoS, not RCE |
| uvicorn | 0 / 0 | 1 (`importer.py import_module(module_str)` — CLI app-loader, startup only) | not request-reachable |
| pydantic | 0 / 0 | 6 (git/release subprocess = build-time; `import_module` in lazy-attr + `ImportString` validator) | not request-reachable in the target's schema |

**No pre-auth RCE candidate.** Every high-value hit is either build-time, startup-only, a fixed-name
optional import, or a doc-example artifact. The one theoretically-interesting primitive — pydantic's
`ImportString` type doing `import_module(module_path)` (`pydantic/_internal/_validators.py:112`) —
requires an **app** to declare an `ImportString` field reachable from a request body; the ZDC target
app (`Message{text:str}`) does not, and it is not part of the "default request/response path."

### Honest manual read of the real surface (where a FastAPI 0-day would live)
- **python-multipart** form/multipart parser (historically CVE-2024-53981 DoS, not RCE).
- **Starlette** `formparsers`/request handling.
- **Uvicorn** HTTP parsing via **httptools/h11** (request smuggling / parser bugs — C extension).
- **pydantic-core** (Rust) JSON/validation core.
These are parser/memory/deser internals — a **fuzzing + deep-manual** game, not route→sink.

## 3. Tool gap (as requested)

patch-intel's methodology (Python-AST wrapper-aware pre-auth route→sink/taint) **does not fit the
FastAPI target**:
- The target has no meaningful application route/auth surface (the app is a 3-endpoint stub); the bug
  must be in framework request-parsing internals the tool doesn't model.
- Key components are **out of language scope**: pydantic-core (**Rust** — the tool has no Rust grammar)
  and uvicorn's httptools/h11 (C extensions). The tool can't reason about them.
- The tool also over-counts pre-auth on a *framework repo* by mapping its `docs_src/`/test apps
  (correctly attributed here, but a reminder: point the tool at the deployed app, not the library repo).
This is a genuine capability gap for "find a 0-day in a framework's parser," which is better served by
a fuzzing harness (Atheris/libFuzzer on the multipart/JSON/HTTP paths) + a silent-fix/variant watcher.

## 4. Cross-target ranking + go/no-go

There are **no new pre-auth RCE candidates** from this sweep. Across all four Python targets:

| # | target | best lead | meets 0-click UNAUTH RCE bar? | go/no-go |
|---|--------|-----------|-------------------------------|----------|
| 1 | litellm | post-auth RCE sinks (is_request_body_safe chain) | No (post-auth) | **No-go** (unauth bar) |
| 2 | vllm | /collective_rpc (dev-gated) + ZMQ pickle (IPC-local) | No (flag/multi-node gated) | **No-go** |
| 3 | airflow | Edge3 worker_api write-traversal | No (auth-gated, off by default) | **No-go** |
| — | fastapi | none found; surface is parser/Rust internals | Unknown (needs fuzzing, not this tool) | **No-go for this tool** |

## 5. Overall read (honest)

The official 2026 list has only **four Python targets, and all four are now exhausted** for
patch-intel's route→sink pre-auth methodology — none yields a static-analysis-led unauth RCE
candidate worth exploit-dev before Dec 1. The remaining 21 targets are C/C++ (nginx $300k, apache2,
envoy, fluentbit, the DBs, kernel, firecracker), Go (grafana, prometheus, kubelet, k8s api,
containerd), Rust-adjacent, Java (springboot, tomcat), PHP (wordpress), or JS (react, nextjs) — i.e.
memory-safety / fuzzing / different-language games, not where this tool's edge lies.

**Recommendation:** stop the Python-application RCE hunt — it's played out for this toolset. Two
honest paths forward: (a) if staying on FastAPI, build a **fuzzing harness** for the multipart/JSON/
HTTP request path (python-multipart + Starlette formparsers + httptools) and a variant/silent-fix
watcher on those repos — the tool can host the watcher but not find the bug; or (b) accept that a
Dec-1 unauth-RCE submission is unlikely from the Python targets and treat patch-intel itself as the
durable deliverable. Do not sink exploit-dev hours into any current lead expecting it to clear the
unauth bar.
