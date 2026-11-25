"""Localhost dynamic-validation harness.

Purpose: auto-triage a RANKED STATIC CANDIDATE against the target's OFFICIAL container image,
pulled and run LOCALLY, to answer one question - "is the sink reachable WITHOUT auth in a
default deployment?" - using a BENIGN probe only. It never weaponizes anything.

Hard safety contract (all enforced in code):
  * default-OFF. Nothing runs unless the caller passes confirm_local_only=True.
  * localhost bind ONLY. Containers are published to 127.0.0.1; probes must target a loopback
    host or they are refused.
  * benign markers ONLY. The probe sends a canary string (and reads it back / checks status /
    checks for a reflected marker). No command payloads, no deserialization gadgets, no OOB.
  * read-only triage. A positive result means "the endpoint answered unauthenticated", i.e.
    reachability - NOT code execution. Turning reachability into RCE is manual, out of scope.

Runtime: rootless podman (daemonless) if available, else docker. If neither is present the
harness degrades to building the candidate request and refusing to send (the original stub
behaviour), so it is always safe to import and call.
"""
from __future__ import annotations
import json
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, asdict
from urllib.parse import urlparse

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


# --------------------------------------------------------------- candidate request
@dataclass(slots=True)
class CandidateRequest:
    method: str
    url: str
    headers: dict
    body: dict | None
    oracle: str


def build_request(base_url: str, route: dict, injected_param: str, marker: str) -> CandidateRequest:
    verb = route["verb"].split("/")[0]
    url = base_url.rstrip("/") + "/" + route["path"].lstrip("/")
    body = {injected_param: marker} if verb in ("POST", "PUT", "PATCH") else None
    return CandidateRequest(verb, url, {"Content-Type": "application/json"}, body,
                            oracle=f"benign reachability probe; marker={marker}")


def is_local_only(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host in LOCAL_HOSTS


# --------------------------------------------------------------- container runtime
def container_runtime() -> str | None:
    for rt in ("podman", "docker"):
        if shutil.which(rt):
            return rt
    return None


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@dataclass(slots=True)
class ValidationResult:
    enabled: bool
    runtime: str | None
    image: str
    reachable_unauth: bool | None     # True/False, or None if not determined
    http_status: int | None
    marker_reflected: bool
    detail: str
    request: dict | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class LocalValidator:
    """Spin an official image on localhost and run a benign reachability probe."""

    def __init__(self, confirm_local_only: bool = False):
        self.confirm = confirm_local_only
        self.runtime = container_runtime()
        self._cid: str | None = None

    # -- lifecycle ------------------------------------------------------------
    def _run(self, *args, timeout=600) -> subprocess.CompletedProcess:
        return subprocess.run([self.runtime, *args], capture_output=True, text=True,
                              errors="replace", timeout=timeout)

    def pull(self, image: str, timeout=1200) -> bool:
        return self._run("pull", image, timeout=timeout).returncode == 0

    def start(self, image: str, container_port: int, env: dict | None = None,
              extra_args: list[str] | None = None) -> int:
        """Start `image`, publishing container_port to a random 127.0.0.1 host port. Returns the host port."""
        host_port = _free_port()
        args = ["run", "-d", "--rm", "-p", f"127.0.0.1:{host_port}:{container_port}"]
        for k, v in (env or {}).items():
            args += ["-e", f"{k}={v}"]
        args += (extra_args or [])
        args.append(image)
        cp = self._run(*args, timeout=120)
        if cp.returncode != 0:
            raise RuntimeError(f"container start failed: {cp.stderr.strip()[:300]}")
        self._cid = cp.stdout.strip()
        return host_port

    def stop(self):
        if self._cid and self.runtime:
            try:
                self._run("rm", "-f", self._cid, timeout=60)
            except (subprocess.SubprocessError, OSError):
                pass
            self._cid = None

    # -- probe ----------------------------------------------------------------
    def _wait_http(self, port: int, path: str = "/", attempts: int = 40, delay: float = 1.0):
        url = f"http://127.0.0.1:{port}{path}"
        for _ in range(attempts):
            try:
                with urllib.request.urlopen(url, timeout=3) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code         # server is up (any HTTP response)
            except (urllib.error.URLError, OSError):
                time.sleep(delay)
        return None

    def benign_probe(self, port: int, route_path: str, verb: str = "GET"):
        """Send a benign canary request to `route_path` unauthenticated. Returns (status, reflected)."""
        marker = f"pintel-canary-{uuid.uuid4().hex[:12]}"
        sep = "&" if "?" in route_path else "?"
        url = f"http://127.0.0.1:{port}{route_path}{sep}probe={marker}"
        if not is_local_only(url):
            raise RuntimeError("refused: probe target is not localhost")
        data = None
        headers = {"User-Agent": "patch-intel-harness/benign"}
        if verb in ("POST", "PUT", "PATCH"):
            data = json.dumps({"probe": marker}).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=verb)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                body = r.read(65536).decode("utf-8", "replace")
                return r.status, (marker in body)
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read(65536).decode("utf-8", "replace")
            except OSError:
                pass
            return e.code, (marker in body)
        except (urllib.error.URLError, OSError):
            return None, False

    # -- orchestration --------------------------------------------------------
    def validate(self, image: str, container_port: int, route_path: str, verb: str = "GET",
                 env: dict | None = None, extra_args: list[str] | None = None,
                 healthcheck_path: str = "/") -> ValidationResult:
        """End-to-end: pull, start on localhost, wait, benign-probe the route, tear down."""
        if not self.confirm:
            return ValidationResult(False, self.runtime, image, None, None, False,
                                    "refused: default-off; pass confirm_local_only=True to opt in")
        if not self.runtime:
            return ValidationResult(False, None, image, None, None, False,
                                    "no container runtime (podman/docker) available; static candidate not dynamically triaged")
        try:
            if not self.pull(image):
                return ValidationResult(True, self.runtime, image, None, None, False,
                                        f"image pull failed for {image}")
            port = self.start(image, container_port, env=env, extra_args=extra_args)
            up = self._wait_http(port, healthcheck_path)
            if up is None:
                return ValidationResult(True, self.runtime, image, None, None, False,
                                        "container did not expose HTTP on localhost within timeout")
            status, reflected = self.benign_probe(port, route_path, verb)
            reachable = status is not None and status not in (401, 403)
            detail = (f"HTTP {status} on unauthenticated {verb} {route_path} "
                      f"(401/403 => auth-gated => not pre-auth); marker_reflected={reflected}. "
                      f"Reachability only - NOT proof of code execution.")
            return ValidationResult(True, self.runtime, image, reachable, status, reflected, detail)
        except Exception as e:
            return ValidationResult(True, self.runtime, image, None, None, False,
                                    f"harness error: {type(e).__name__}: {str(e)[:200]}")
        finally:
            self.stop()


# -------------------------------------------------- legacy stub-compatible send
def send(req: CandidateRequest, confirm_local_only: bool = False):
    """Back-compat: refuses unless localhost + confirm. Prefer LocalValidator.validate()."""
    if not (confirm_local_only and is_local_only(req.url)):
        return {"sent": False,
                "reason": "refused: requires confirm_local_only and a localhost target",
                "request": asdict(req)}
    return {"sent": False,
            "reason": "use LocalValidator for benign localhost probing against an official image",
            "request": req.__dict__}
