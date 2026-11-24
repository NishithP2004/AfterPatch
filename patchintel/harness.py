"""Dynamic-validation harness (design + safe stub).

Deliberately does NOT attack anything. It only builds a *candidate request* from a ranked
finding and refuses to send unless pointed at an explicit localhost target with --confirm.
Wire per-target request templates + oracles when validating locally.
"""
from __future__ import annotations
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(slots=True)
class CandidateRequest:
    method: str
    url: str
    headers: dict
    body: dict | None
    oracle: str


LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}


def build_request(base_url: str, route: dict, injected_param: str, marker: str) -> CandidateRequest:
    verb = route["verb"].split("/")[0]
    url = base_url.rstrip("/") + "/" + route["path"].lstrip("/")
    body = {injected_param: marker} if verb in ("POST", "PUT", "PATCH") else None
    return CandidateRequest(verb, url, {"Content-Type": "application/json"}, body,
                            oracle=f"expect side-effect / collaborator hit for marker={marker}")


def is_local_only(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host in LOCAL_HOSTS


def send(req: CandidateRequest, confirm_local_only: bool = False):
    """Refuses unless target is localhost AND confirm flag is set. Returns a dict result."""
    if not (confirm_local_only and is_local_only(req.url)):
        return {"sent": False, "reason": "refused: requires --confirm-local-only and a localhost target",
                "request": req.__dict__}
    # Intentionally left unimplemented: wire httpx here for local-only validation.
    return {"sent": False, "reason": "stub: local send not implemented; wire httpx per-target",
            "request": req.__dict__}
