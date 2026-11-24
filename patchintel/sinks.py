"""Dangerous-sink inventory with route-proximity ranking.

Primary engine: ripgrep (fast, always available). Optional: Semgrep with a vendored
offline ruleset (patchintel/rules/python-sinks.yml) so it works with no network.
Sinks are ranked by proximity/reachability to the PRE-AUTH route set from authmap.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, asdict

# name -> (regex, weight, cwe). Weight: RCE > deser > SSTI > SSRF > traversal.
SINK_PATTERNS: dict[str, tuple[str, int, str]] = {
    "os_command":      (r"\b(os\.system|os\.popen|subprocess\.(run|Popen|call|check_output|check_call)|pty\.spawn)\s*\(", 100, "CWE-78"),
    "code_eval":       (r"(?<![\w.])(eval|exec)\s*\(|\bcompile\s*\(", 95, "CWE-95"),
    "dynamic_import":  (r"\b(__import__|importlib\.import_module|import_module)\s*\(", 70, "CWE-94"),
    "unsafe_deser":    (r"\b(pickle\.loads|pickle\.load|cloudpickle\.load|jsonpickle\.decode|yaml\.load)\s*\(", 85, "CWE-502"),
    "ssti_jinja":      (r"\b(Template\s*\(|from_string\s*\(|\.render\s*\()", 55, "CWE-1336"),
    "ssrf_http":       (r"\b(requests|httpx|aiohttp|urllib\.request|urlopen)\b.*\b(get|post|put|request|Client|stream)\b", 50, "CWE-918"),
    "path_traversal":  (r"\b(open|os\.path\.join|send_file|FileResponse|shutil\.(copy|move)|extractall)\s*\(", 40, "CWE-22"),
    "sql_raw":         (r"\b(execute|executemany|raw|text)\s*\(\s*f?[\"']?.*(SELECT|INSERT|UPDATE|DELETE)", 45, "CWE-89"),
}

# These, when attacker-influenced, are especially dangerous as "callback/plugin module path" loads.
PLUGIN_LOAD_HINT = re.compile(r"(callback|custom_logger|custom_handler|plugin|module_path|hook|guardrail)", re.IGNORECASE)


@dataclass(slots=True)
class SinkHit:
    sink_type: str
    cwe: str
    weight: int
    file: str
    lineno: int
    text: str
    plugin_hint: bool = False


def _rg_available() -> bool:
    return shutil.which("rg") is not None


def inventory(root: str, subdir: str = "") -> list[SinkHit]:
    base = os.path.join(root, subdir) if subdir else root
    hits: list[SinkHit] = []
    if _rg_available():
        hits = _rg_scan(base, root)
    else:
        hits = _py_scan(base, root)
    return hits


def _rg_scan(base: str, root: str) -> list[SinkHit]:
    hits: list[SinkHit] = []
    for sink, (pat, weight, cwe) in SINK_PATTERNS.items():
        try:
            proc = subprocess.run(
                ["rg", "-n", "--no-heading", "-g", "*.py",
                 "-g", "!*/test*", "-g", "!*/.venv/*", "-g", "!*/node_modules/*", pat, base],
                capture_output=True, text=True, timeout=120,
            )
        except (subprocess.TimeoutExpired, OSError):
            continue
        for line in proc.stdout.splitlines():
            m = re.match(r"^(.*?):(\d+):(.*)$", line)
            if not m:
                continue
            fpath, lno, txt = m.group(1), int(m.group(2)), m.group(3).strip()
            hits.append(SinkHit(sink, cwe, weight, os.path.relpath(fpath, root), lno, txt[:240],
                                bool(PLUGIN_LOAD_HINT.search(txt))))
    return hits


def _py_scan(base: str, root: str) -> list[SinkHit]:
    compiled = {k: (re.compile(v[0]), v[1], v[2]) for k, v in SINK_PATTERNS.items()}
    hits: list[SinkHit] = []
    for dp, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "node_modules", "__pycache__", "test", "tests"}]
        for f in files:
            if not f.endswith(".py"):
                continue
            fp = os.path.join(dp, f)
            try:
                lines = open(fp, encoding="utf-8", errors="ignore").read().splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                for sink, (rx, weight, cwe) in compiled.items():
                    if rx.search(line):
                        hits.append(SinkHit(sink, cwe, weight, os.path.relpath(fp, root), i,
                                            line.strip()[:240], bool(PLUGIN_LOAD_HINT.search(line))))
    return hits


def rank_by_proximity(hits: list[SinkHit], pre_auth_files: set[str]) -> list[dict]:
    """Boost sinks that live in files containing a PRE-AUTH route (reachability proxy)."""
    out = []
    for h in hits:
        score = h.weight
        in_preauth = h.file in pre_auth_files
        if in_preauth:
            score += 60
        if h.plugin_hint:
            score += 15
        d = asdict(h)
        d["score"] = score
        d["in_preauth_file"] = in_preauth
        out.append(d)
    out.sort(key=lambda d: d["score"], reverse=True)
    return out


def semgrep_scan(root: str, ruleset: str) -> list[dict]:
    """Optional: run vendored offline Semgrep ruleset. Returns [] if semgrep absent/fails."""
    if shutil.which("semgrep") is None or not os.path.exists(ruleset):
        return []
    try:
        proc = subprocess.run(
            ["semgrep", "--config", ruleset, "--json", "--quiet",
             "--metrics=off", "--error", root],
            capture_output=True, text=True, timeout=600,
        )
        data = json.loads(proc.stdout or "{}")
    except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
        return []
    results = []
    for r in data.get("results", []):
        results.append({
            "check_id": r.get("check_id"),
            "file": os.path.relpath(r.get("path", ""), root),
            "lineno": r.get("start", {}).get("line"),
            "message": (r.get("extra", {}) or {}).get("message", "")[:200],
        })
    return results
