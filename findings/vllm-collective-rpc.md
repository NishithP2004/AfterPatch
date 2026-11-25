# vLLM `/collective_rpc` — deep verification (static/local only)

**Target:** vllm-project/vllm @ `e66bede56be433f55c936db3ea80864492c296fe` (main, cloned 2026-11-24)
**Method:** source reading only. No server started, no requests sent, no exploitation, nothing pushed.
**Question:** is the scan's top lead (`POST /collective_rpc`, flagged as unauth RPC dispatch to workers)
a genuine 0-click **unauthenticated** RCE per the Zero Day Cloud bar?

---

## 1. Auth reality — NOT reachable in a default deployment

**The endpoint is dev-mode gated.** `/collective_rpc` lives in a *development* router:

- Route def: `vllm/entrypoints/serve/dev/rpc/api_router.py:23` `@router.post("/collective_rpc")`.
- It is attached only by `register_vllm_dev_api_routers()`
  (`vllm/entrypoints/serve/__init__.py:53-55`), which opens with an explicit
  `logger.warning("SECURITY WARNING: Development endpoints are enabled! This should NOT be used in production!")`
  (`serve/__init__.py:44-47`).
- That function is called **only** under a flag:
  `vllm/entrypoints/launchers/api_server/routers.py:46-49`
  ```py
  if envs.VLLM_SERVER_DEV_MODE:
      from vllm.entrypoints.serve import register_vllm_dev_api_routers
      register_vllm_dev_api_routers(app)
  ```
- Default is OFF: `vllm/envs.py:184` `VLLM_SERVER_DEV_MODE: bool = False`;
  `envs.py:1569` `lambda: bool(int(os.getenv("VLLM_SERVER_DEV_MODE", "0")))`.
- Grep confirms the rpc router has **no other attachment path** (only `serve/__init__.py:55`).

So on a standard `vllm serve` the route **does not exist** (404). It only appears with
`VLLM_SERVER_DEV_MODE=1` in the environment.

**Auth-middleware prefix gap (separate, real, lower-tier finding).** Even when the operator sets
`--api-key`, the API-key auth middleware would NOT protect this endpoint:

- Auth is added only when a key is configured: `serve/middleware/register.py:33-36`
  (`if tokens := [...]: app.add_middleware(AuthenticationMiddleware, tokens=tokens)`).
- `AuthenticationMiddleware` only guards a prefix allowlist:
  `serve/middleware/authenticate.py:12` `GUARDED_PREFIX = ("/v1", "/v2", "/inference", "/cohere")`
  and `:61` `if url_path.startswith(GUARDED_PREFIX) and not self.verify_token(...)`.
- `/collective_rpc` is not under any guarded prefix → it is served **without auth even with
  `--api-key` set** (same as `/health`). So: dev mode gates existence; api-key never covers it.

**Net auth verdict:** unauthenticated *iff* `VLLM_SERVER_DEV_MODE=1`. That is a non-default,
explicitly-warned operator opt-in, not the default posture.

---

## 2. Code-exec reality — strong primitive, but input-channel limited over HTTP

Dispatch chain (no method allowlist anywhere):
`dev/rpc/api_router.py:48 collective_rpc` → `engine_client.collective_rpc`
→ `async_llm.py:1279` → `core.py:1242 model_executor.collective_rpc`
→ `multiproc_executor.py:472` → worker busy loop `_execute_worker_rpc`
→ `getattr(self.worker, method)(*args, **kwargs)` (multiproc_executor.py, `_execute_worker_rpc`).

Central sink `vllm/v1/serial_utils.py:485 run_method`:
```py
if isinstance(method, bytes):
    func = partial(cloudpickle.loads(method), obj)   # <-- arbitrary-code RCE
elif isinstance(method, str):
    func = getattr(obj, method)                       # <-- arbitrary worker method by name
...
return func(*args, **kwargs)
```

- **Over HTTP the method is a JSON value** (`body.get("method")`, api_router.py:40) → it can only
  be a **string**, never `bytes`. The handler even documents this: *"only serialized string
  args/kwargs are passed"* (api_router.py:46-47), `args: list[str]`, `kwargs: dict[str,str]`.
  So the clean `cloudpickle.loads` RCE branch is **not reachable from the HTTP endpoint**.
- The reachable HTTP primitive is **arbitrary worker-method invocation by name with string
  args** (`getattr(worker, method)(*strs)`). No allowlist filters `method`. This is powerful
  (the full Worker / `worker_extension_cls` method surface is exposed) but it is not a guaranteed
  one-shot RCE: it needs a worker method that turns string args into code execution
  (e.g. a loader/qualname-resolver gadget such as `WorkerWrapperBase.init_worker` →
  `resolve_obj_by_qualname`, worker_base.py:303/329 — though its `all_kwargs: list[dict]`
  signature doesn't match `list[str]` cleanly). Gadget-finding is the real work.

---

## 3. Verdict — (b) RCE-class, but requires a non-default flag; fails the unauth-default bar

Classification **(b)**: a genuine code-exec-class dispatch, but it is **not** a 0-click
unauthenticated RCE on a default deployment. It requires `VLLM_SERVER_DEV_MODE=1`
(explicitly warned, off by default). The auth-middleware prefix gap is a real, reportable
weakness (dev endpoints uncovered by `--api-key`) but is bounded by the same dev-mode gate.
For **Zero Day Cloud's unauthenticated bar this is a dead end**; for an ordinary bug bounty it
is a medium "dev-mode endpoints bypass api-key auth" report, not a headline RCE.

Confidence: **high** on the auth gate (clear flag + single attachment path); **high** that the
HTTP channel cannot reach the cloudpickle branch; **medium** that the string-getattr primitive
reaches clean RCE even in dev mode (gadget-dependent).

---

## 4. Next-best direction for vLLM (and the fallback)

The HTTP route surface does not expose an unauth RCE by default. The genuinely promising vLLM
pre-auth RCE surface is the **distributed messaging layer (ZMQ) with pickle/cloudpickle**, which
hits the `bytes → cloudpickle.loads` branch that HTTP can't:

- `vllm/v1/executor/multiproc_executor.py:1210` `cloudpickle.loads(method)` — the *same*
  `collective_rpc` worker loop, but fed from the internal `rpc_broadcast_mq`, which **can** carry
  a `bytes` method → arbitrary code. The broadcast socket binds TCP:
  `vllm/distributed/device_communicators/shm_broadcast.py:576` `self.remote_socket.bind("tcp://{connect_ip}:0")`,
  with `pickle.loads` on received buffers at `shm_broadcast.py:1041,1057`.
- Other network pickle sinks: `distributed/utils.py:336/356/384/399`, `parallel_state.py:975`,
  KV-events PUB `config/kv_events.py:23 tcp://*:5557`.

**Recommendation:** treat `/collective_rpc` (HTTP) as closed for the unauth bar. If staying on
vLLM, pivot to the **ZMQ/shm_broadcast pickle surface** — determine whether, in a default
single-node `vllm serve`, any of these sockets bind to a routable interface (`0.0.0.0` /
`VLLM_HOST_IP`) reachable pre-auth (ZMQ has no auth); that is the classic vLLM pre-auth-RCE
shape and worth a focused static pass. Otherwise, **pivot to the Airflow Edge3 worker_api
path-traversal** lead (the one target where the tool surfaced an actual request→sink taint
path: `providers/edge3/.../worker_api/routes/logs.py:184`), confirming first whether the Edge3
API is reachable unauthenticated.
