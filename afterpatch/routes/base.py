from __future__ import annotations
import ast
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(slots=True)
class RouteRecord:
    framework: str
    verb: str
    path: str
    file: str
    lineno: int
    handler: str
    # Dependency *target function names* attached directly at the route or handler signature.
    direct_deps: list[str] = field(default_factory=list)
    # The router/blueprint variable this route was registered on (for router-level deps).
    router_var: str | None = None
    # Whether the handler body references a request/auth object (filled later).
    notes: list[str] = field(default_factory=list)


class RouteExtractor(Protocol):
    name: str
    def extract(self, tree: ast.AST, file: str) -> list[RouteRecord]: ...
    # Router-level dependencies: router_var -> [dep target names]
    def router_level_deps(self, tree: ast.AST, file: str) -> dict[str, list[str]]: ...


def get_extractors(names: list[str] | None = None) -> list[RouteExtractor]:
    from .fastapi_extractor import FastAPIExtractor
    from .flask_extractor import FlaskExtractor
    all_ex = {"fastapi": FastAPIExtractor(), "flask": FlaskExtractor()}
    if not names:
        return list(all_ex.values())
    return [all_ex[n] for n in names if n in all_ex]


# ---- shared AST helpers ----
def call_target_name(node: ast.AST) -> str | None:
    """Return dotted name of a called function, e.g. Depends(x) -> 'x', a.b.c -> 'a.b.c'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parts = []
        cur: ast.AST = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def extract_depends_targets(node: ast.AST) -> list[str]:
    """Find all Depends(X)/Security(X) targets inside an arbitrary AST subtree."""
    out: list[str] = []
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            fn = call_target_name(n.func)
            if fn and fn.rsplit(".", 1)[-1] in ("Depends", "Security"):
                if n.args:
                    t = call_target_name(n.args[0])
                    if t:
                        out.append(t.rsplit(".", 1)[-1])
    return out
