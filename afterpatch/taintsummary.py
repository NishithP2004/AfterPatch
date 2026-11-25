"""Summary-based INTERPROCEDURAL taint (Tier 1, item 2) for Python.

Computes per-function taint SUMMARIES bottom-up over the call graph:
  - summary_return : which params can flow to the function's return value
  - summary_sink   : which params can reach a dangerous sink (directly, or through a callee
                     whose own summary says that argument position reaches a sink)
then STITCHES route-entry -> sink across function boundaries: starting from a pre-auth
handler's request-derived values, it follows assignments AND calls (using callee summaries)
to report "attacker-controlled bytes actually reach the sink", not "a sink exists in a file".

Dependency-free (stdlib ast). Approximate (name-based call resolution, source-order flow, no
alias/field sensitivity) but genuinely interprocedural and evidence-emitting. Honest confidence:
'medium' for a stitched cross-function flow, 'heuristic' for a single-hop in-handler flow.
"""
from __future__ import annotations
import ast
import os
from dataclasses import dataclass, field

from .taint import TaintPath

_REQUEST_SOURCES = ("request", "req", "body", "data", "payload", "params", "query",
                    "form", "json", "args", "kwargs", "input", "user_config", "config")
# callees treated as taint pass-throughs (identity-ish) when their body isn't in the repo
_PASSTHROUGH = {"str", "bytes", "bytearray", "repr", "format", "join", "strip", "lstrip",
                "rstrip", "lower", "upper", "decode", "encode", "get", "loads", "load",
                "read", "json", "dumps", "replace", "split", "format_map", "f"}


@dataclass(slots=True)
class FnModel:
    name: str
    file: str
    lineno: int
    node: ast.AST
    params: list[str]
    summary_return: set[str] = field(default_factory=set)
    summary_sink: set[str] = field(default_factory=set)


def _call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _params(fn: ast.AST) -> list[str]:
    a = fn.args
    return [p.arg for p in (a.posonlyargs + a.args + a.kwonlyargs)]


class SummaryTaintEngine:
    name = "summary-interproc"

    def available(self) -> bool:
        return True

    def analyze(self, root: str, pre_auth_files: set[str], sink_hits: list) -> list[TaintPath]:
        # sink location index
        sink_lines: dict[str, dict[int, str]] = {}
        for h in sink_hits:
            sink_lines.setdefault(h.file, {})[h.lineno] = h.sink_type

        fns = self._index(root, sink_lines)
        if not fns:
            return []
        by_name: dict[str, list[FnModel]] = {}
        for fm in fns:
            by_name.setdefault(fm.name, []).append(fm)

        def resolve(name: str) -> FnModel | None:
            lst = by_name.get(name)
            return lst[0] if lst else None

        self._compute_summaries(fns, resolve, sink_lines)

        # stitch: pre-auth handlers -> sinks
        paths: list[TaintPath] = []
        for fm in fns:
            if fm.file not in pre_auth_files:
                continue
            seeds = self._request_seeds(fm.node)
            if not seeds:
                continue
            reached = self._propagate(fm, seeds, resolve, sink_lines)[0]
            for (stype, line, prov, hops) in reached:
                conf = "medium" if hops else "heuristic"
                detail = (f"request-derived value ({sorted(prov)[:3]}) reaches a {stype} sink "
                          + (f"across {hops} call-hop(s): {' -> '.join(hops)}" if hops
                             else "within the handler")
                          + "; summary-based interprocedural flow, confirm manually.")
                paths.append(TaintPath(self.name, fm.file, line, stype,
                                       f"request-derived: {sorted(seeds)[:3]}", conf, detail))
        # dedup
        seen, out = set(), []
        for p in paths:
            k = (p.file, p.sink_line, p.sink_type)
            if k not in seen:
                seen.add(k); out.append(p)
        return out

    # ---- indexing ----
    def _index(self, root: str, sink_lines) -> list[FnModel]:
        skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build",
                ".tools", "tests", "test"}
        out: list[FnModel] = []
        for dp, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in skip]
            for f in files:
                if not f.endswith(".py"):
                    continue
                fp = os.path.join(dp, f)
                try:
                    tree = ast.parse(open(fp, encoding="utf-8", errors="ignore").read(), filename=fp)
                except (OSError, SyntaxError, ValueError):
                    continue
                rel = os.path.relpath(fp, root)
                for n in ast.walk(tree):
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        out.append(FnModel(n.name, rel, n.lineno, n, _params(n)))
        return out

    # ---- summaries (fixpoint, bottom-up via repeated passes) ----
    def _compute_summaries(self, fns, resolve, sink_lines):
        changed = True
        rounds = 0
        while changed and rounds < 8:
            changed = False
            rounds += 1
            for fm in fns:
                seeds = set(fm.params)
                if not seeds:
                    continue
                reached, ret_prov = self._propagate(fm, seeds, resolve, sink_lines, summary_mode=True)
                sink_prov = set()
                for (_stype, _line, prov, _hops) in reached:
                    sink_prov |= (prov & set(fm.params))
                ret_params = ret_prov & set(fm.params)
                if not sink_prov <= fm.summary_sink:
                    fm.summary_sink |= sink_prov; changed = True
                if not ret_params <= fm.summary_return:
                    fm.summary_return |= ret_params; changed = True

    # ---- core intra-function propagation (used for both summaries and stitching) ----
    def _propagate(self, fm: FnModel, seed_names: set[str], resolve, sink_lines, summary_mode=False):
        tainted: dict[str, set[str]] = {s: {s} for s in seed_names}
        reached: list[tuple] = []
        ret_prov: set[str] = set()
        file_sinks = sink_lines.get(fm.file, {})

        def names_in(node) -> set[str]:
            prov: set[str] = set()
            for n in ast.walk(node):
                if isinstance(n, ast.Name) and n.id in tainted:
                    prov |= tainted[n.id]
            return prov

        def call_return_taint(call: ast.Call) -> set[str]:
            prov = set()
            callee = resolve(_call_name(call.func))
            for i, arg in enumerate(call.args):
                ap = names_in(arg)
                if not ap:
                    continue
                cname = _call_name(call.func)
                if callee and i < len(callee.params) and callee.params[i] in callee.summary_return:
                    prov |= ap
                elif callee is None and cname in _PASSTHROUGH:
                    prov |= ap
            # method-style passthrough: x.strip() etc. carry x's taint
            if isinstance(call.func, ast.Attribute) and _call_name(call.func) in _PASSTHROUGH:
                prov |= names_in(call.func.value)
            return prov

        def expr_taint(e) -> set[str]:
            prov = names_in(e)
            for n in ast.walk(e):
                if isinstance(n, ast.Call):
                    prov |= call_return_taint(n)
            return prov

        def check_call_sinks(call: ast.Call, line: int):
            # (a) direct dangerous-sink line with a tainted argument
            stype = file_sinks.get(line)
            arg_prov = set()
            for a in list(call.args) + [kw.value for kw in call.keywords]:
                arg_prov |= expr_taint(a)
            if stype and arg_prov:
                reached.append((stype, line, arg_prov, []))
            # (b) INTERPROCEDURAL: tainted arg lands in a callee param that reaches a sink
            callee = resolve(_call_name(call.func))
            if callee and callee.summary_sink and not (summary_mode and callee is fm):
                for i, arg in enumerate(call.args):
                    ap = expr_taint(arg)
                    if ap and i < len(callee.params) and callee.params[i] in callee.summary_sink:
                        # find a representative sink line inside the callee
                        cl = next(iter(sink_lines.get(callee.file, {})), callee.lineno)
                        stype2 = sink_lines.get(callee.file, {}).get(cl, "via-" + callee.name)
                        reached.append((stype2, line, ap, [f"{fm.name}()->{callee.name}()"]))

        # walk the function body in source order
        for node in ast.walk(fm.node):
            if isinstance(node, ast.Assign):
                prov = expr_taint(node.value)
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        if prov:
                            tainted[t.id] = prov
                        else:
                            tainted.pop(t.id, None)
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and isinstance(getattr(node, "target", None), ast.Name):
                if getattr(node, "value", None) is not None:
                    prov = expr_taint(node.value)
                    if prov:
                        tainted[node.target.id] = tainted.get(node.target.id, set()) | prov
            elif isinstance(node, ast.Return) and node.value is not None:
                ret_prov |= expr_taint(node.value)
            elif isinstance(node, ast.Call):
                check_call_sinks(node, getattr(node, "lineno", 0))
        return reached, ret_prov

    def _request_seeds(self, fn: ast.AST) -> set[str]:
        seeds: set[str] = set()
        for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs:
            if any(s in a.arg.lower() for s in _REQUEST_SOURCES):
                seeds.add(a.arg)
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign):
                src = ast.dump(n.value).lower()
                if any(s in src for s in _REQUEST_SOURCES):
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            seeds.add(t.id)
        return seeds
