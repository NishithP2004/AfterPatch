"""Localhost validation harness: safety guards (offline; no container pulled)."""
import os
import pytest
from patchintel import harness


def test_default_off_refuses():
    v = harness.LocalValidator(confirm_local_only=False)
    r = v.validate("docker.io/library/nginx", 80, "/")
    assert r.enabled is False
    assert "default-off" in r.detail


def test_localhost_guard():
    assert harness.is_local_only("http://127.0.0.1:8000/x")
    assert harness.is_local_only("http://localhost/x")
    assert not harness.is_local_only("http://10.0.0.5/x")
    assert not harness.is_local_only("http://example.com/x")


def test_build_request_marker():
    req = harness.build_request("http://127.0.0.1:8000", {"verb": "POST", "path": "/run"},
                                "cmd", "CANARY123")
    assert req.url == "http://127.0.0.1:8000/run" and req.body == {"cmd": "CANARY123"}


def test_send_refuses_nonlocal():
    req = harness.build_request("http://evil.example", {"verb": "GET", "path": "/"}, "x", "m")
    out = harness.send(req, confirm_local_only=True)
    assert out["sent"] is False


@pytest.mark.skipif(os.environ.get("PINTEL_HARNESS_LIVE") != "1",
                    reason="live container test; set PINTEL_HARNESS_LIVE=1 to run (needs podman+network)")
def test_live_httpbin():
    v = harness.LocalValidator(confirm_local_only=True)
    r = v.validate("docker.io/kennethreitz/httpbin", 80, "/get", healthcheck_path="/get")
    assert r.reachable_unauth is True and r.http_status == 200 and r.marker_reflected is True
    g = v.validate("docker.io/kennethreitz/httpbin", 80, "/basic-auth/user/passwd", healthcheck_path="/get")
    assert g.reachable_unauth is False and g.http_status == 401
