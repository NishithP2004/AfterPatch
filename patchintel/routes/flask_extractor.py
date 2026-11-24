from __future__ import annotations
import ast
from .base import RouteRecord, call_target_name

_DECOR_METHODS = {"route", "get", "post", "put", "delete", "patch"}
_AUTH_DECORATORS = {"login_required", "auth_required", "jwt_required", "requires_auth", "admin_required"}


class FlaskExtractor:
    name = "flask"

    def extract(self, tree: ast.AST, file: str) -> list[RouteRecord]:
        out: list[RouteRecord] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            decorator_names = [call_target_name(d.func) if isinstance(d, ast.Call) else call_target_name(d)
                               for d in node.decorator_list]
            decorator_names = [d.rsplit(".", 1)[-1] for d in decorator_names if d]
            auth_decos = [d for d in decorator_names if d in _AUTH_DECORATORS or "require" in d or "auth" in d]
            for dec in node.decorator_list:
                r = self._route(dec, node, file, auth_decos)
                if r:
                    out.append(r)
        return out

    def _route(self, dec, fn, file, auth_decos):
        if not isinstance(dec, ast.Call):
            return None
        tgt = call_target_name(dec.func)
        if not tgt:
            return None
        parts = tgt.split(".")
        method = parts[-1]
        if method not in _DECOR_METHODS:
            return None
        router_var = parts[-2] if len(parts) >= 2 else None
        path = None
        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
            path = dec.args[0].value
        if path is None:
            return None
        verb = "GET"
        if method != "route":
            verb = method.upper()
        else:
            for kw in dec.keywords:
                if kw.arg == "methods":
                    vals = [e.value for e in getattr(kw.value, "elts", []) if isinstance(e, ast.Constant)]
                    if vals:
                        verb = "/".join(str(v).upper() for v in vals)
        # Flask auth is usually a decorator; expose as direct_deps so the mapper resolves it.
        return RouteRecord(framework="flask", verb=verb, path=path, file=file, lineno=fn.lineno,
                           handler=getattr(fn, "name", "?"), direct_deps=list(auth_decos), router_var=router_var)

    def router_prefixes(self, tree: ast.AST, file: str) -> dict[str, str]:
        return {}

    def router_level_deps(self, tree: ast.AST, file: str) -> dict[str, list[str]]:
        return {}
