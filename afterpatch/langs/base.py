"""Shared types for language extractors."""
from __future__ import annotations
import os
from dataclasses import dataclass, field


@dataclass(slots=True)
class Entrypoint:
    """A language's closest equivalent of an externally-reachable entrypoint.

    kind: 'http_route' | 'http_handler' | 'servlet' | 'network_fn' | 'request_parser'
          | 'exported_fn' | 'deserializer' | 'main'
    verb/path: for HTTP-ish entrypoints (else '')
    reachable_unauth: tri-state (True/False/None=unknown). For languages without an auth
          model we record None and rank by entrypoint proximity instead.
    """
    language: str
    kind: str
    name: str
    file: str
    lineno: int
    verb: str = ""
    path: str = ""
    reachable_unauth: bool | None = None
    note: str = ""


def iter_files(root: str, extensions: tuple[str, ...]):
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build",
            ".tools", "testdata", "vendor"}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if f.endswith(extensions):
                yield os.path.join(dp, f)


def read_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return b""
