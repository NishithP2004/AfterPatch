"""Ghidra-headless function-level bindiff (silent-fix localizer for binary targets).

Given a PATCHED vs UNPATCHED build of a binary (e.g. redis-server at two adjacent releases),
run Ghidra `analyzeHeadless` on both with FunctionHashExport.py, then diff the per-function
mnemonic-sequence hashes to localize the functions the fix changed. This is a BinDiff-equivalent
that is reliably scriptable headless with stock Ghidra (no BinDiff plugin / BSim server needed).

This is a LENS, not a trigger: it points at the changed function. Deciding whether that function
is an unauth-reachable sink still needs manual RE / fuzzing.
"""
from __future__ import annotations
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, asdict

SCRIPT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "scripts", "bindiff")
POSTSCRIPT = "FunctionHashExport.java"

# function-name hints that a changed function may be an externally-reachable sink
SINK_NAME_HINTS = re.compile(
    r"(parse|read|recv|request|header|url|uri|cmd|command|exec|process|decode|deserial|"
    r"unmarshal|lua|script|eval|format|printf|memcpy|strcpy|alloc|buf|input|net|conn|"
    r"query|auth|acl|cluster|replica)", re.IGNORECASE)


def _java_home() -> str | None:
    """Resolve a JDK home for Ghidra (it refuses to prompt headless, and newer Ghidra needs a
    recent JDK). Prefer the highest-versioned JDK under /usr/lib/jvm, then $JAVA_HOME, then PATH."""
    best = None
    best_ver = -1
    jvm_root = "/usr/lib/jvm"
    if os.path.isdir(jvm_root):
        for name in os.listdir(jvm_root):
            cand = os.path.join(jvm_root, name)
            if not os.path.exists(os.path.join(cand, "bin", "java")):
                continue
            m = re.search(r"(\d+)", name)
            ver = int(m.group(1)) if m else 0
            if ver > best_ver:
                best_ver, best = ver, cand
    if best:
        return best
    jh = os.environ.get("JAVA_HOME")
    if jh and os.path.exists(os.path.join(jh, "bin", "java")):
        return jh
    java = shutil.which("java")
    if java:
        return os.path.dirname(os.path.dirname(os.path.realpath(java)))
    return None


def ghidra_home(explicit: str | None = None) -> str | None:
    for cand in filter(None, [explicit, os.environ.get("GHIDRA_HOME")]):
        if os.path.exists(os.path.join(cand, "support", "analyzeHeadless")):
            return cand
    # search common install roots
    for root in ("/workspace/zeroday-cloud/ghidra-dist", "/opt", "/usr/local"):
        if not os.path.isdir(root):
            continue
        for name in sorted(os.listdir(root)):
            cand = os.path.join(root, name)
            if os.path.exists(os.path.join(cand, "support", "analyzeHeadless")):
                return cand
    return None


def available(explicit: str | None = None) -> bool:
    return ghidra_home(explicit) is not None


def analyze_binary(binary: str, out_json: str, gh_home: str, timeout: int = 2400) -> bool:
    """Run analyzeHeadless on one binary, exporting function hashes to out_json."""
    headless = os.path.join(gh_home, "support", "analyzeHeadless")
    with tempfile.TemporaryDirectory() as proj:
        cmd = [headless, proj, "pintel_bindiff",
               "-import", binary,
               "-scriptPath", SCRIPT_DIR,
               "-postScript", POSTSCRIPT, os.path.abspath(out_json),
               "-deleteProject"]
        env = dict(os.environ)
        jh = _java_home()
        if jh:
            env["JAVA_HOME"] = jh
        cp = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                            timeout=timeout, env=env)
    return os.path.exists(out_json)


@dataclass(slots=True)
class FuncDelta:
    name: str
    status: str          # changed | added | removed
    hash_old: str
    hash_new: str
    ninsn_old: int
    ninsn_new: int
    sink_hint: bool
    rank: int


def diff_exports(json_old: str, json_new: str) -> list[dict]:
    a = json.load(open(json_old))
    b = json.load(open(json_new))
    names = set(a) | set(b)
    deltas: list[FuncDelta] = []
    for n in names:
        fa, fb = a.get(n), b.get(n)
        if fa and fb:
            if fa["hash"] == fb["hash"]:
                continue
            status, ho, hn = "changed", fa["hash"], fb["hash"]
            no, nn = fa["ninsn"], fb["ninsn"]
        elif fb and not fa:
            status, ho, hn, no, nn = "added", "", fb["hash"], 0, fb["ninsn"]
        else:
            status, ho, hn, no, nn = "removed", fa["hash"], "", fa["ninsn"], 0
        hint = bool(SINK_NAME_HINTS.search(n))
        # rank: changed+sinkhint highest; bigger instruction delta ranks up
        base = {"changed": 60, "added": 40, "removed": 30}[status]
        rank = base + (40 if hint else 0) + min(abs(nn - no), 20)
        deltas.append(FuncDelta(n, status, ho, hn, no, nn, hint, rank))
    deltas.sort(key=lambda d: -d.rank)
    return [asdict(d) for d in deltas]


def run_pair(bin_old: str, bin_new: str, gh_home: str | None = None,
             out_dir: str | None = None) -> dict:
    home = ghidra_home(gh_home)
    if home is None:
        return {"error": "Ghidra not found; set GHIDRA_HOME or install under ghidra-dist/"}
    out_dir = out_dir or tempfile.mkdtemp(prefix="pintel-bindiff-")
    os.makedirs(out_dir, exist_ok=True)
    jo = os.path.join(out_dir, "old.json")
    jn = os.path.join(out_dir, "new.json")
    ok_o = analyze_binary(bin_old, jo, home)
    ok_n = analyze_binary(bin_new, jn, home)
    if not (ok_o and ok_n):
        return {"error": "analyzeHeadless failed to export function hashes",
                "old_ok": ok_o, "new_ok": ok_n, "out_dir": out_dir}
    deltas = diff_exports(jo, jn)
    return {
        "ghidra_home": home,
        "old": bin_old,
        "new": bin_new,
        "functions_old": len(json.load(open(jo))),
        "functions_new": len(json.load(open(jn))),
        "changed": sum(1 for d in deltas if d["status"] == "changed"),
        "added": sum(1 for d in deltas if d["status"] == "added"),
        "removed": sum(1 for d in deltas if d["status"] == "removed"),
        "deltas": deltas,
        "out_dir": out_dir,
    }
