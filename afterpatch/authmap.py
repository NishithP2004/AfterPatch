"""Wrapper-aware auth-boundary mapper (the core component).

Computes, per route, whether it is reachable PRE-AUTH, correctly resolving
dependency *wrappers* that call an auth function internally (the thing a naive
"does the handler literally Depends(user_api_key_auth)?" grep over-counts).

Algorithm:
  1. Index every function def in the repo -> its Depends() targets + body call names.
  2. Seed the "auth-enforcing" set from name patterns (+ optional auto-detect of the
     most-used Depends target across routes).
  3. Fixpoint: a function is auth-enforcing if it is seeded, OR any of its Depends
     targets is auth-enforcing, OR its body calls an auth-enforcing function.
  4. A route is PRE-AUTH iff none of its effective deps (handler sig + route-level +
     router-level) is auth-enforcing and its handler body doesn't call one.
"""
from __future__ import annotations
import ast
import os
from collections import Counter
from dataclasses import dataclass, field, asdict
from typing import Final

from .config import AuthConfig, last_name
from .routes import get_extractors, RouteRecord
from .routes.base import extract_depends_targets, call_target_name


@dataclass(slots=True)
class FuncInfo:
    name: str
    file: str
    lineno: int
    depends_targets: list[str] = field(default_factory=list)
    body_calls: set[str] = field(default_factory=set)


@dataclass(slots=True)
class RouteVerdict:
    verb: str
    path: str
    file: str
    lineno: int
    handler: str
    framework: str
    pre_auth: bool
    effective_deps: list[str]
    reason: str


def _iter_py(root: str):
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tools", "tests", "test"}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if f.endswith(".py"):
                yield os.path.join(dirpath, f)


def _parse(path: str) -> ast.AST | None:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            return ast.parse(fh.read(), filename=path)
    except (SyntaxError, ValueError):
        return None


def build_function_index(root: str) -> dict[str, list[FuncInfo]]:
    index: dict[str, list[FuncInfo]] = {}
    for path in _iter_py(root):
        tree = _parse(path)
        if tree is None:
            continue
        rel = os.path.relpath(path, root)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                deps = extract_depends_targets(node.args)
                # Also treat auth-ish decorators as "deps" so decorator-based auth resolves.
                for d in node.decorator_list:
                    nm = call_target_name(d.func) if isinstance(d, ast.Call) else call_target_name(d)
                    if nm:
                        deps.append(last_name(nm))
                calls: set[str] = set()
                for n in ast.walk(node):
                    if isinstance(n, ast.Call):
                        t = call_target_name(n.func)
                        if t:
                            calls.add(last_name(t))
                fi = FuncInfo(node.name, rel, node.lineno, [last_name(d) for d in deps], calls)
                index.setdefault(node.name, []).append(fi)
    return index


def _autodetect_auth_names(routes: list[RouteRecord]) -> list[str]:
    """The Depends target used by the most routes is very likely the auth dependency."""
    c = Counter()
    for r in routes:
        for d in set(r.direct_deps):
            c[d] += 1
    if not c:
        return []
    top, n = c.most_common(1)[0]
    # Only trust auto-detect if it guards a meaningful share of routes.
    return [top] if n >= max(3, int(0.15 * len(routes))) else []


def compute_auth_enforcing(index: dict[str, list[FuncInfo]], cfg: AuthConfig,
                           routes: list[RouteRecord]) -> tuple[set[str], set[str], list[str]]:
    """Returns (enforcing, seed, detected).

    Closure edges are DEPENDENCY edges only (Depends/Security params + auth decorators),
    never arbitrary body-call transitivity -- that would mark the whole repo as authed.
    A function may also be enforcing if its body *directly* calls a SEED auth primitive
    (handles wrappers that call e.g. ``user_api_key_auth(request)`` inline instead of via Depends).
    """
    patterns = cfg.compile()
    seed: set[str] = set()
    for name in index:
        if any(p.fullmatch(name) or p.search(name) for p in patterns):
            seed.add(name)
    detected: list[str] = []
    if cfg.autodetect:
        detected = _autodetect_auth_names(routes)
        seed.update(detected)
    enforcing = set(seed)
    changed = True
    while changed:
        changed = False
        for name, infos in index.items():
            if name in enforcing:
                continue
            for fi in infos:
                # (a) a dependency param resolves to an auth-enforcing function (transitive), or
                # (b) the body directly calls a *seed* auth primitive (one-step, no explosion).
                if any(d in enforcing for d in fi.depends_targets) or (fi.body_calls & seed):
                    enforcing.add(name)
                    changed = True
                    break
    return enforcing, seed, detected


def detect_frameworks(root: str) -> list[str]:
    """Pick route extractors by what the repo actually imports (avoids cross-matching)."""
    import re as _re
    fa = fl = 0
    pat_fa = _re.compile(r"\b(from|import)\s+(fastapi|starlette)\b")
    pat_fl = _re.compile(r"\b(from|import)\s+flask\b")
    for path in _iter_py(root):
        try:
            head = open(path, encoding="utf-8", errors="ignore").read(4000)
        except OSError:
            continue
        if pat_fa.search(head):
            fa += 1
        if pat_fl.search(head):
            fl += 1
    picked = []
    if fa:
        picked.append("fastapi")
    if fl and fl >= 0.2 * max(fa, 1):
        picked.append("flask")
    return picked or ["fastapi", "flask"]


def map_routes(root: str, cfg: AuthConfig | None = None,
               extractor_names: list[str] | None = None) -> tuple[list[RouteVerdict], dict]:
    cfg = cfg or AuthConfig()
    if extractor_names is None:
        extractor_names = detect_frameworks(root)
    extractors = get_extractors(extractor_names)
    all_routes: list[RouteRecord] = []
    router_deps: dict[str, list[str]] = {}
    for path in _iter_py(root):
        tree = _parse(path)
        if tree is None:
            continue
        rel = os.path.relpath(path, root)
        for ex in extractors:
            try:
                recs = ex.extract(tree, rel)
                prefixes = ex.router_prefixes(tree, rel) if hasattr(ex, "router_prefixes") else {}
                for r in recs:
                    if r.router_var and r.router_var in prefixes:
                        pre = prefixes[r.router_var].rstrip("/")
                        if not r.path.startswith(pre):
                            r.path = pre + "/" + r.path.lstrip("/")
                all_routes.extend(recs)
                for rv, deps in ex.router_level_deps(tree, rel).items():
                    router_deps.setdefault((rel, rv), []).extend(last_name(d) for d in deps)
            except Exception:
                continue
    # Dedupe across extractors/frameworks: keep the richest record per location.
    dedup: dict[tuple, RouteRecord] = {}
    for r in all_routes:
        k = (r.verb, r.path, r.file, r.lineno)
        if k not in dedup or len(r.direct_deps) > len(dedup[k].direct_deps):
            dedup[k] = r
    all_routes = list(dedup.values())

    index = build_function_index(root)
    enforcing, seed, detected = compute_auth_enforcing(index, cfg, all_routes)

    verdicts: list[RouteVerdict] = []
    for r in all_routes:
        eff = [last_name(d) for d in r.direct_deps]
        if r.router_var and (r.file, r.router_var) in router_deps:
            eff += router_deps[(r.file, r.router_var)]
        # handler body auth call?
        handler_calls: set[str] = set()
        for fi in index.get(r.handler, []):
            if fi.file == r.file:
                handler_calls |= fi.body_calls
        guarding = sorted({d for d in eff if d in enforcing} | (handler_calls & seed))
        pre_auth = not guarding
        if pre_auth:
            reason = f"no auth-enforcing dependency among {eff or ['<none>']}" \
                     + ("; handler body calls no auth fn" if handler_calls else "")
        else:
            reason = f"guarded by auth-enforcing: {guarding}"
        verdicts.append(RouteVerdict(r.verb, r.path, r.file, r.lineno, r.handler, r.framework,
                                     pre_auth, sorted(set(eff)), reason))
    meta = {
        "total_routes": len(verdicts),
        "pre_auth_routes": sum(1 for v in verdicts if v.pre_auth),
        "auth_enforcing_functions": sorted(enforcing),
        "autodetected_auth": detected,
    }
    return verdicts, meta


def verdicts_to_dict(verdicts: list[RouteVerdict]) -> list[dict]:
    return [asdict(v) for v in verdicts]
