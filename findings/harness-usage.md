# Localhost dynamic-validation harness — usage & safety

`patchintel/harness.py` auto-triages a **ranked static candidate** against the target's
**official container image**, pulled and run **locally**, to answer one question:
*is the sink reachable WITHOUT auth in a default deployment?* — using a **benign probe only**.

## Safety contract (enforced in code)
- **Default-OFF.** Nothing runs unless you pass `--confirm-local-only` (CLI) /
  `confirm_local_only=True` (API). Without it the harness returns `enabled=false, refused`.
- **Localhost bind ONLY.** The container is published to `127.0.0.1:<randomport>`; the probe URL
  is asserted to be a loopback host or it is refused.
- **Benign markers ONLY.** The probe appends a random `?probe=pintel-canary-<hex>` (and a JSON
  `{"probe": …}` body for write verbs) and checks the HTTP status + whether the canary is
  reflected. No command/deserialization/OOB payloads are ever sent.
- **Reachability, not RCE.** A positive result means "the endpoint answered unauthenticated"
  (HTTP not in {401,403}). Turning reachability into code execution is manual and out of scope.

## Runtime
Rootless **podman** (daemonless) is used if present, else docker. Rootless podman works in this
sandbox (verified), so official images can be pulled from docker.io and run on localhost with
no privileged daemon. If no runtime is present the harness degrades to a safe refusal.

## CLI
```bash
cd patch-intel && . .venv/bin/activate && export PYTHONPATH=.
# default-off: this REFUSES (prints enabled=false)
python -m patchintel.cli harness --image docker.io/library/nginx --container-port 80 --route /

# opt-in benign probe of an unauthenticated route
python -m patchintel.cli harness --confirm-local-only \
  --image docker.io/kennethreitz/httpbin --container-port 80 \
  --route /get --verb GET --healthcheck /get
# -> reachable_unauth=true, http_status=200, marker_reflected=true

# an auth-gated route is correctly reported as NOT pre-auth
python -m patchintel.cli harness --confirm-local-only \
  --image docker.io/kennethreitz/httpbin --container-port 80 \
  --route /basic-auth/user/passwd --healthcheck /get
# -> reachable_unauth=false, http_status=401
```

Pass container env with repeatable `--env K=V` (e.g. to enable a dev flag you want to probe).

## Verified proof
Against `docker.io/kennethreitz/httpbin` (official image, pulled locally via podman):
- `GET /get` → `reachable_unauth=true, http_status=200, marker_reflected=true`
  (the benign canary reached the handler unauthenticated and was echoed back).
- `GET /basic-auth/user/passwd` → `reachable_unauth=false, http_status=401` (auth-gated).

The live end-to-end test is `tests/test_harness.py::test_live_httpbin`, gated behind
`PINTEL_HARNESS_LIVE=1` so the default suite stays offline.

## Limitations
- Reachability ≠ exploitability. This tool decides *pre-auth reachability of an endpoint*, which
  is exactly the gate the static ranker needs confirmed; it does not and will not prove RCE.
- Some ZDC target images are large (model servers) and need specific run flags / GPUs; supply
  them via `--env`/extra args. The harness does not guess a target's correct bring-up.
- Status-code heuristic (401/403 ⇒ gated) can misjudge apps that return 200 with an auth error
  body; treat a 200 as "answered", then read the body.
