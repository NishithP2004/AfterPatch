"""Shared config + small helpers used across modules."""
from __future__ import annotations
import os
import re
from dataclasses import dataclass, field
from typing import Final

# Default name patterns that identify an *authentication* dependency/function.
# A dependency is "auth-enforcing" if it (transitively) reaches one of these.
# Override via CLI --auth-pattern; auto-detection augments this at runtime.
DEFAULT_AUTH_PATTERNS: Final[tuple[str, ...]] = (
    r"user_api_key_auth",
    r".*require.*auth.*",
    r".*auth.*required.*",
    r"login_required",
    r"jwt_required",
    r"verify.*(token|jwt|auth|key|credential)",
    r"authenticate\w*",
    r"get_current_(user|active_user)",
    r"check.*(auth|token|api_key)",
    r".*admin.*(required|only|guard)",
    r"write_admin|read_admin",  # common wrapper naming
)

# HTTP verbs that denote a route decorator / add_api_route method.
HTTP_VERBS: Final[frozenset[str]] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "trace",
     "api_route", "websocket", "route", "add_api_route", "add_url_rule", "add_websocket_route"}
)


@dataclass(slots=True)
class AuthConfig:
    auth_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_AUTH_PATTERNS))
    autodetect: bool = True

    def compile(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.auth_patterns]


@dataclass(slots=True)
class LLMConfig:
    """Local-LLM (Ollama) config for patch-semantics inference. All local; never a remote API."""
    model: str = field(default_factory=lambda: os.environ.get("AFTERPATCH_LLM_MODEL") or os.environ.get("PATCHINTEL_LLM_MODEL") or "gemma4:e2b")
    host: str = field(default_factory=lambda: os.environ.get("AFTERPATCH_LLM_HOST") or os.environ.get("PATCHINTEL_LLM_HOST") or "http://localhost:11434")
    enabled: bool = True


def last_name(node_name: str) -> str:
    """Normalize 'module.deps.user_api_key_auth' -> 'user_api_key_auth'."""
    return node_name.rsplit(".", 1)[-1]
