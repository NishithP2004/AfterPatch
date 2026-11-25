# vLLM ZMQ/pickle surface + Airflow Edge3 path-traversal — deep verification

Static/local source review only. No servers started, no requests sent, no exploitation, nothing
pushed/contacted. Commits are local. Targets at the scanned commits:
- vllm-project/vllm @ `e66bede56be433f55c936db3ea80864492c296fe` (main, 2026-11-24)
- apache/airflow @ `9d13d244` (v3.5.0, 2026-11-24)

The Zero Day Cloud bar = **0-click UNAUTHENTICATED RCE on a DEFAULT deployment.**

====================================================================================
## PART 1 — vLLM ZMQ / pickle RCE surface

### Q: In a default single-node `vllm serve`, does any socket feeding an unpickling sink bind to a ROUTABLE interface?  ANSWER: No.

### 1. rpc_broadcast_mq → `cloudpickle.loads` (the real exec sink)
- Sink: `vllm/v1/executor/multiproc_executor.py` worker loop `_execute_worker_rpc`:
  `isinstance(method, bytes) -> func = partial(cloudpickle.loads(method), self.worker)`
  (also `multiproc_executor.py:1210` same pattern). A **bytes** `method` over the broadcast MQ
  = arbitrary code execution.
- Transport is chosen in `vllm/distributed/device_communicators/shm_broadcast.py` MessageQueue
  `__init__`:
  - local readers use IPC: `:545 local_subscribe_addr = get_open_zmq_ipc_path()` → `:547 self.local_socket.bind(local_subscribe_addr)`.
  - **TCP socket is created ONLY when `n_remote_reader > 0`**: `:565 if n_remote_reader > 0:` …
    `:568-569 if not connect_ip: connect_ip = get_ip()` … `:576 self.remote_socket.bind(f"tcp://{connect_ip}:0")`.
    Else `:582 self.remote_socket = None`.
- `n_remote_reader = n_reader - n_local_reader` (`:516`). The executor builds it with
  `MessageQueue(self.world_size, self.local_world_size, connect_ip=mq_connect_ip, …)`
  (`multiproc_executor.py:203-209`). **Single-node: `world_size == local_world_size` → `n_remote_reader == 0` → NO TCP bind.**
- `get_open_zmq_ipc_path()` returns `ipc://{VLLM_RPC_BASE_PATH}/{uuid4()}`
  (`vllm/utils/network_utils.py:175-177`) — a **filesystem UDS**, not TCP, not abstract.
- `connect_ip` would be `get_ip()` (the node's routable IP, `network_utils.py:52`) — but only used
  in the multi-node (`n_remote_reader>0`) branch.
- **Verdict (b): RCE-capable but IPC/localhost-only by default.** A routable TCP bind appears only
  in a multi-node / distributed (TP/PP across nodes) deployment, and then on the node IP inside a
  (presumed trusted) cluster fabric. Not the default posture.

### 2. Frontend ↔ EngineCore ZMQ channel → msgpack with pickle fallback
- The custom msgpack decoder *can* deserialize pickle/cloudpickle, but only behind a flag:
  `vllm/v1/serial_utils.py:476-483` `if envs.VLLM_ALLOW_INSECURE_SERIALIZATION: if code==CUSTOM_TYPE_PICKLE: return pickle.loads(data) …` else `raise NotImplementedError`.
- Default is OFF: `vllm/envs.py:246 VLLM_ALLOW_INSECURE_SERIALIZATION: bool = False`
  (`:1838 int(os.getenv(...,"0"))`).
- Transport: core input/output addresses are IPC when co-located:
  `vllm/v1/engine/utils.py:1161-1172` `client_local_only … return get_open_zmq_ipc_path()` else
  `get_tcp_uri(host, 0)` with `host = parallel_config.data_parallel_master_ip`.
- **Verdict (b)/(c): double-gated.** By default the channel is IPC AND the pickle branch is disabled
  (msgpack only). Reaching pickle needs `VLLM_ALLOW_INSECURE_SERIALIZATION=1`; reaching it remotely
  additionally needs multi-node DP (TCP). Not default.

### 3. KV-events publisher (`tcp://*:5557`)
- Disabled by default: `vllm/config/kv_events.py:14 enable_kv_cache_events: bool = False`;
  `kv_events_config: KVEventsConfig | None = None` (`config/vllm.py:513`).
- When enabled it is a **PUB** (sends, doesn't unpickle inbound): `kv_events.py:435 self._pub = self._ctx.socket(zmq.PUB)`, encoded with **msgpack** `:479 self._pack = msgspec.msgpack.Encoder()`.
- **Verdict (c): not a pickle/exec sink** (off by default; publisher; msgpack).

### 4. distributed/utils.py + parallel_state.py pickle
- `vllm/distributed/utils.py` `recv_obj/broadcast_obj/recv` do `pickle.loads(self.store.get(...))`
  (`:335-339, :357, :384-399`) where `self.store` is a **torch.distributed TCPStore** inside a
  `StatelessProcessGroup` (`:287, :564-596`, `create_tcp_store` `:268-285`).
- `vllm/distributed/parallel_state.py:975 obj = pickle.loads(object_tensor.numpy().tobytes())`
  reads from `torch.distributed.recv(...)` over the CPU collective group — intra-process-group.
- These StatelessProcessGroups are only built for distributed features
  (`stateless_coordinator.py:120`, `all2all.py:453`, `weight_transfer/nccl_common.py:208/233`),
  i.e. data-parallel / expert-parallel / KV-weight transfer — multi-process/multi-node. The store
  host is the DP master IP; in single-node it's local. Reaching it = joining the torch process
  group on MASTER_PORT (trusted-cluster assumption).
- **Verdict (b): RCE-capable but intra-cluster; not default-exposed.**

### PART 1 overall
**No socket that feeds an unpickling sink binds to a routable interface in a default single-node
`vllm serve`.** The transports are filesystem UDS (IPC), the one genuinely dangerous network path
(multi-node broadcast / DP store) is a non-default distributed config on the cluster fabric, and the
frontend↔core pickle path is additionally gated by `VLLM_ALLOW_INSECURE_SERIALIZATION=False`. Current
main is hardened exactly against the historical "pickle over an exposed ZMQ port" bug. **Fails the
unauth-default bar.**

====================================================================================
## PART 2 — Airflow Edge3 worker_api path-traversal (logs.py)

File: `providers/edge3/src/airflow/providers/edge3/worker_api/routes/logs.py`

### Auth: authenticated (JWT), not reachable unauthenticated
- Both routes declare auth deps:
  - `:logfile_path` GET → `dependencies=[Depends(jwt_token_authorization_rest)]`
  - `:push_logs` POST (the write sink) → `dependencies=[Depends(jwt_token_authorization_rest)]`
- `jwt_token_authorization_rest` (`worker_api/auth.py`) validates the `Authorization` JWT:
  shared-secret mode uses `_shared_secret_validator()` → `JWTValidator(secret_key=conf.get("api_auth","jwt_secret"), audience="api")` and enforces a signed `method` claim matching the path
  (`_check_method_claim`). OIDC mode (`[edge] trusted_jwks_url` set) validates against a JWKS.
- `api_auth.jwt_secret` is a server secret (`airflow/api_fastapi/auth/tokens.py:596/620`
  `get_signing_key("api_auth","jwt_secret", make_secret_key_if_needed)`) — generated if unset, not a
  known default. An attacker cannot forge a token without it.

### Mounting: not present in a default Airflow 3.5.0
- The worker API is served by the edge3 **provider plugin**, gated on a config flag:
  `plugins/edge_executor_plugin.py:60 EDGE_EXECUTOR_ACTIVE = conf.getboolean("edge","api_enabled", fallback="False")`; the plugin registers `fastapi_apps = [_get_api_endpoint()]` (`:100`) only when active.
- `[edge] api_enabled` default = **False** (`get_provider_info.py` option default `"False"`).
- So it requires: edge3 provider installed + EdgeExecutor + `[edge] api_enabled=True`. None are the
  default (Airflow 3.5.0 ships Local/Celery executor, edge3 not enabled).

### The traversal (what the attacker controls)
- `push_logs` builds `logfile_path = Path(base_log_folder, _logfile_path(task, body.task_instance_id))`
  then `with logfile_path.open("a") as logfile: logfile.write(body.log_chunk_data)` — an **append
  WRITE** of attacker-controlled `body.log_chunk_data`.
- The relative component `_logfile_path` is rendered from the TaskInstance filename template (DB) or,
  for callback jobs, taken from `json.loads(command).get("log_path")` stored by the scheduler. Path
  params `dag_id/task_id/run_id` feed the template; a `..`-bearing value could escape
  `base_log_folder`. **If controllable, this is arbitrary file write → RCE (e.g. drop a DAG .py).**
- But it is a **write primitive behind authentication** (needs a valid edge-worker JWT), so even the
  file-read sibling (`logfile_path` GET) is auth-gated.

### PART 2 verdict
**(b): write-capable path-traversal (potential RCE via arbitrary file write), but AUTHENTICATED and
not present in a default Airflow 3.5.0.** Triple-gated: edge3 provider + EdgeExecutor + `api_enabled`,
then a JWT signed with the deployment `jwt_secret` (+ matching `method` claim). **Fails the unauth
RCE bar.** Arbitrary file read alone (the GET) is likewise auth-gated. Possible authenticated-worker
bug-bounty angle, not a Zero Day Cloud unauth candidate.

====================================================================================
## OVERALL RECOMMENDATION

Both leads **fail the Zero Day Cloud unauthenticated-RCE bar** and are **not worth exploit-dev** for
the competition:
- vLLM: all pickle sinks are IPC/local by default; network (TCP) pickle only in multi-node/DP, and
  the frontend↔core pickle path is flag-gated. The project has clearly hardened this class.
- Airflow Edge3: auth-gated (worker JWT) and off by default.

Recommended next step (honest): **stop chasing these two.** For the unauth bar, the realistic options
are (1) a focused pass over vLLM's *default-exposed* HTTP endpoints for a non-RCE-but-serious bug
(the dev-mode/auth-prefix gap is the best vLLM finding so far — a bounty-tier auth bypass, not ZDC),
or (2) **pivot target**. Given the tool's edge is Python pre-auth reachability and these AI/infra
servers are hardened against default-exposed unauth RCE, a database target (Redis/Postgres/MariaDB,
$100k, pre-auth RCE) or a web-server/C target is a different (harder, memory-safety) game better
suited to fuzzing than this tool. Net: treat the tool as the durable asset; a Dec-1 unauth-RCE
submission from these two leads is not on the table.
