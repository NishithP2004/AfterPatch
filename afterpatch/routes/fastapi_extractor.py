from __future__ import annotations
import ast
from .base import RouteRecord, call_target_name, extract_depends_targets

_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "trace", "api_route", "websocket"}


class FastAPIExtractor:
    name = "fastapi"

    def extract(self, tree: ast.AST, file: str) -> list[RouteRecord]:
        out: list[RouteRecord] = []
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            # Handler-signature deps (Depends in params: defaults + Annotated).
            handler_deps = self._handler_deps(node)
            for dec in node.decorator_list:
                r = self._route_from_decorator(dec, node, file, handler_deps)
                if r:
                    out.append(r)
        # add_api_route(path, endpoint, methods=[...]) registrations
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = call_target_name(node.func)
                if fn and fn.rsplit(".", 1)[-1] == "add_api_route":
                    r = self._add_api_route(node, file)
                    if r:
                        out.append(r)
        return out

    def _handler_deps(self, fn: ast.AST) -> list[str]:
        deps: list[str] = []
        args = fn.args  # type: ignore[attr-defined]
        for a in list(args.args) + list(args.kwonlyargs) + list(args.posonlyargs):
            if a.annotation is not None:
                deps += extract_depends_targets(a.annotation)
        for d in list(args.defaults) + [d for d in args.kw_defaults if d is not None]:
            deps += extract_depends_targets(d)
        return deps

    def _route_from_decorator(self, dec, fn, file, handler_deps):
        if not isinstance(dec, ast.Call):
            return None
        tgt = call_target_name(dec.func)
        if not tgt:
            return None
        parts = tgt.split(".")
        verb = parts[-1]
        if verb not in _VERBS:
            return None
        router_var = parts[-2] if len(parts) >= 2 else None
        path = None
        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
            path = dec.args[0].value
        if path is None:
            return None
        deps = list(handler_deps)
        # route-level dependencies=[Depends(...)]
        for kw in dec.keywords:
            if kw.arg == "dependencies":
                deps += extract_depends_targets(kw.value)
        return RouteRecord(
            framework="fastapi", verb=verb.upper(), path=path, file=file,
            lineno=fn.lineno, handler=getattr(fn, "name", "?"),
            direct_deps=deps, router_var=router_var,
        )

    def _add_api_route(self, node: ast.Call, file: str):
        if not node.args:
            return None
        path = node.args[0].value if isinstance(node.args[0], ast.Constant) else None
        if not isinstance(path, str):
            return None
        verb = "ANY"
        deps: list[str] = []
        for kw in node.keywords:
            if kw.arg == "methods":
                vals = [e.value for e in getattr(kw.value, "elts", []) if isinstance(e, ast.Constant)]
                if vals:
                    verb = "/".join(str(v).upper() for v in vals)
            if kw.arg == "dependencies":
                deps += extract_depends_targets(kw.value)
        router_var = None
        rt = call_target_name(node.func)
        if rt and "." in rt:
            router_var = rt.rsplit(".", 1)[0].rsplit(".", 1)[-1]
        return RouteRecord(framework="fastapi", verb=verb, path=path, file=file,
                           lineno=node.lineno, handler="<add_api_route>", direct_deps=deps, router_var=router_var)


    def router_prefixes(self, tree: ast.AST, file: str) -> dict[str, str]:
        """var -> prefix for APIRouter(prefix="...") (intra-file; cross-file include_router not resolved)."""
        out: dict[str, str] = {}
        for node in ast.walk(tree):
            call = node.value if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call) else None
            if call is None:
                continue
            fn = call_target_name(call.func)
            if not (fn and fn.rsplit(".", 1)[-1] == "APIRouter"):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else ([node.target] if isinstance(node.target, ast.Name) else [])
            for kw in call.keywords:
                if kw.arg == "prefix" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    for t in targets:
                        if isinstance(t, ast.Name):
                            out[t.id] = kw.value.value
        return out

    def router_level_deps(self, tree: ast.AST, file: str) -> dict[str, list[str]]:
        """APIRouter(dependencies=[...]) assigned to a var, and include_router(..., dependencies=[...])."""
        out: dict[str, list[str]] = {}
        for node in ast.walk(tree):
            call = node.value if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call) else None
            if call is None:
                continue
            fn = call_target_name(call.func)
            if not (fn and fn.rsplit(".", 1)[-1] in ("APIRouter", "FastAPI")):
                continue
            deps = []
            for kw in call.keywords:
                if kw.arg == "dependencies":
                    deps += extract_depends_targets(kw.value)
            if not deps:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else ([node.target] if isinstance(node.target, ast.Name) else [])
            for t in targets:
                if isinstance(t, ast.Name):
                    out.setdefault(t.id, []).extend(deps)
        return out
