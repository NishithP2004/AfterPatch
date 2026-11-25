"""Pluggable taint / data-flow engine interface.

Turns 'sink near a pre-auth route' into a (candidate) source->sink path.

Engines:
  - CodeQLEngine: real inter-procedural data-flow via CodeQL (if the CLI + python pack
    are available). Highest fidelity.
  - JoernEngine: CPG-based (if `joern` on PATH). Alternative.
  - BuiltinHeuristicEngine: dependency-free intraprocedural AST heuristic that ships working:
    within a pre-auth handler, does a request-derived value reach a dangerous sink's args?

Selection: `get_engine("auto")` picks CodeQL > Joern > builtin.
"""
from __future__ import annotations
import ast
import os
import shutil
import subprocess
from dataclasses import dataclass, asdict
from typing import Protocol


@dataclass(slots=True)
class TaintPath:
    engine: str
    file: str
    sink_line: int
    sink_type: str
    source_hint: str
    confidence: str          # "high" | "medium" | "heuristic"
    detail: str


class TaintEngine(Protocol):
    name: str
    def available(self) -> bool: ...
    def analyze(self, root: str, pre_auth_files: set[str], sink_hits: list) -> list[TaintPath]: ...


# ---------------- Builtin heuristic (always ships working) ----------------
_REQUEST_SOURCES = ("request", "req", "body", "data", "payload", "params", "query",
                    "form", "json", "args", "kwargs", "input", "user_config", "config")


class BuiltinHeuristicEngine:
    name = "builtin-heuristic"

    def available(self) -> bool:
        return True

    def analyze(self, root: str, pre_auth_files: set[str], sink_hits: list) -> list[TaintPath]:
        from .sinks import SINK_PATTERNS
        paths: list[TaintPath] = []
        # Only bother with sinks that live in a pre-auth file (reachability proxy).
        targets = [h for h in sink_hits if h.file in pre_auth_files]
        by_file: dict[str, list] = {}
        for h in targets:
            by_file.setdefault(h.file, []).append(h)
        for rel, hits in by_file.items():
            abs_f = os.path.join(root, rel)
            try:
                tree = ast.parse(open(abs_f, encoding="utf-8", errors="ignore").read(), filename=abs_f)
            except (OSError, SyntaxError, ValueError):
                continue
            for fn in [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                req_names = self._request_bound_names(fn)
                if not req_names:
                    continue
                lo, hi = fn.lineno, getattr(fn, "end_lineno", fn.lineno + 400)
                for h in hits:
                    if not (lo <= h.lineno <= hi):
                        continue
                    sink_call = self._sink_call_on_line(fn, h.lineno)
                    if sink_call is not None and self._args_use(sink_call, req_names):
                        paths.append(TaintPath(
                            self.name, rel, h.lineno, h.sink_type,
                            f"request-derived name(s): {sorted(req_names)[:4]}", "heuristic",
                            f"within handler '{fn.name}' a request-derived value appears to reach "
                            f"a {h.sink_type} sink; intraprocedural heuristic - confirm manually."))
        return paths

    def _request_bound_names(self, fn: ast.AST) -> set[str]:
        names: set[str] = set()
        for a in fn.args.args + fn.args.kwonlyargs + fn.args.posonlyargs:  # type: ignore[attr-defined]
            if any(s in a.arg.lower() for s in _REQUEST_SOURCES):
                names.add(a.arg)
        # vars assigned from a request-derived expression (await request.json(), body.get(...), etc.)
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign):
                src = ast.dump(n.value)
                if any(s in src.lower() for s in _REQUEST_SOURCES):
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            names.add(t.id)
        return names

    def _sink_call_on_line(self, fn: ast.AST, line: int):
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and getattr(n, "lineno", None) == line:
                return n
        return None

    def _args_use(self, call: ast.Call, names: set[str]) -> bool:
        for n in ast.walk(call):
            if isinstance(n, ast.Name) and n.id in names:
                return True
        return False


# ---------------- CodeQL ----------------
class CodeQLEngine:
    name = "codeql"

    def __init__(self, codeql_bin: str | None = None):
        self.bin = codeql_bin or os.environ.get("CODEQL_BIN") or shutil.which("codeql") or self._bundled()

    @staticmethod
    def _bundled() -> str | None:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cand = os.path.join(here, ".tools", "codeql", "codeql")
        return cand if os.path.exists(cand) else None

    def available(self) -> bool:
        if not self.bin or not os.path.exists(self.bin):
            return False
        try:
            subprocess.run([self.bin, "--version"], capture_output=True, timeout=30, check=True)
            return True
        except (subprocess.SubprocessError, OSError):
            return False

    def analyze(self, root: str, pre_auth_files: set[str], sink_hits: list) -> list[TaintPath]:
        """Build a CodeQL DB and run the standard python security suite. Results are mapped
        to TaintPath (high confidence when the result file is a pre-auth file).

        NOTE: DB build is slow (minutes) for large repos; callers gate this behind a flag.
        """
        import json, tempfile
        db = tempfile.mkdtemp(prefix="pintel-codeql-db-")
        out = os.path.join(db, "results.sarif")
        try:
            subprocess.run([self.bin, "database", "create", db + "/db", "--language=python",
                            "--source-root", root, "--overwrite"],
                           capture_output=True, text=True, timeout=1800, check=True)
            subprocess.run([self.bin, "database", "analyze", db + "/db",
                            "codeql/python-queries:codeql-suites/python-security-extended.qls",
                            "--format=sarifv2.1.0", "--output", out, "--threads=0"],
                           capture_output=True, text=True, timeout=1800, check=True)
            data = json.load(open(out))
        except (subprocess.SubprocessError, OSError, ValueError) as e:
            return [TaintPath("codeql", "-", 0, "-", "-", "medium",
                              f"CodeQL available but analysis did not complete: {e}")]
        paths: list[TaintPath] = []
        for run in data.get("runs", []):
            for r in run.get("results", []):
                for loc in r.get("locations", []):
                    pl = loc.get("physicalLocation", {})
                    uri = pl.get("artifactLocation", {}).get("uri", "")
                    line = pl.get("region", {}).get("startLine", 0)
                    rel = os.path.relpath(os.path.join(root, uri), root)
                    conf = "high" if rel in pre_auth_files else "medium"
                    paths.append(TaintPath("codeql", rel, line,
                                           r.get("ruleId", "")[:60], "codeql-source", conf,
                                           (r.get("message", {}) or {}).get("text", "")[:200]))
        return paths


# ---------------- Joern ----------------
class JoernEngine:
    name = "joern"

    def available(self) -> bool:
        return shutil.which("joern") is not None

    def analyze(self, root: str, pre_auth_files: set[str], sink_hits: list) -> list[TaintPath]:
        # Interface stub: wire a Joern CPGQL script here when joern is installed.
        # Setup: see README (sdk install joern). Left as a clean plug-in point.
        return [TaintPath("joern", "-", 0, "-", "-", "medium",
                          "Joern present but query script not bundled; see README to enable.")]


def get_engine(prefer: str = "auto", allow_codeql: bool = True) -> TaintEngine:
    from .taintsummary import SummaryTaintEngine
    if prefer in ("builtin", "summary"):
        return SummaryTaintEngine()
    if prefer == "builtin-intra":
        return BuiltinHeuristicEngine()
    if prefer == "codeql":
        return CodeQLEngine()
    if prefer == "joern":
        return JoernEngine()
    # auto
    cq = CodeQLEngine()
    if allow_codeql and cq.available():
        return cq
    jo = JoernEngine()
    if jo.available():
        return jo
    from .taintsummary import SummaryTaintEngine
    return SummaryTaintEngine()



# ---------------- CodeQL custom pre-auth source seeding (Tier 1.2) ----------------
def preauth_pack_dir() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "codeql", "queries")


def write_preauth_sources(route_verdicts, out_path: str) -> int:
    """Emit a CodeQL data-extension (preauth-sources.yml) listing (file, handler) rows for
    every PRE-AUTH route, so the custom query pack seeds OUR entrypoints as taint sources.

    route_verdicts: iterable of objects/dicts with .file/.handler/.pre_auth (authmap verdicts).
    Returns the number of rows written. This fuses our auth-boundary differentiator with
    CodeQL's interprocedural dataflow. (The CodeQL DB build is slow; gated behind --enable-codeql.)
    """
    rows = []
    for v in route_verdicts:
        pre = v.get("pre_auth") if isinstance(v, dict) else getattr(v, "pre_auth", False)
        if not pre:
            continue
        f = v.get("file") if isinstance(v, dict) else getattr(v, "file", "")
        h = v.get("handler") if isinstance(v, dict) else getattr(v, "handler", "")
        if f and h:
            rows.append((f, h))
    rows = sorted(set(rows))
    body = ["extensions:",
            "  - addsTo:",
            "      pack: afterpatch/preauth-queries",
            "      extensible: preauthSourceRow",
            "    data:"]
    for f, h in rows:
        body.append(f'      - [{_yaml_str(f)}, {_yaml_str(h)}]')
    with open(out_path, "w") as fh:
        fh.write("\n".join(body) + "\n")
    return len(rows)


def _yaml_str(x: str) -> str:
    return '"' + x.replace("\\", "\\\\").replace('"', '\\"') + '"'


def paths_to_dict(paths: list[TaintPath]) -> list[dict]:
    return [asdict(p) for p in paths]
