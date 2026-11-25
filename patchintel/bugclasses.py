"""First-class bug-class detectors with reachability ranking (Tier 2, item 4).

Beyond the command-exec-centric `sinks` inventory, these emit richer, CONTEXT-AWARE findings
per weakness class, each ranked by pre-auth reachability (frontier) and demoted when a mitigating
guard is present in the same function:

  - insecure_deserialization : py pickle/yaml.load + a `__reduce__` gadget def; Go gob.Decode;
                               Java readObject/XMLDecoder; Ruby Marshal.load; .NET BinaryFormatter.
  - ssrf                     : url/param -> http client; demoted if an allowlist/validate guard is
                               in-scope; ESCALATED if redirects are explicitly followed.
  - ssti                     : Jinja2 render_template_string / from_string; Thymeleaf / Freemarker /
                               Velocity template eval; escalated when a request-param is in scope.
  - path_traversal_zipslip   : archive extractall/extract/unzip WITHOUT a path-normalization guard.
  - auth_bypass              : an auth guard REMOVED across history (reuses the guard-removal machinery).

Each finding carries evidence + a guard_present flag so a human triages the un-guarded, pre-auth
ones first. Multi-language via regex with an enclosing-function window for guard context.
"""
from __future__ import annotations
import os
import re
from dataclasses import dataclass, asdict, field

from .langs.base import iter_files

# ---------------------------------------------------------------- detectors
# (name -> (regex, cwe, base_weight, languages, extensions))
_DESER = {
    "py_pickle":       (r"\b(pickle|cpickle|_pickle|cloudpickle|dill)\.(loads?|Unpickler)\s*\(", "CWE-502", 85, (".py",)),
    "py_yaml":         (r"\byaml\.(load|unsafe_load|full_load)\s*\(", "CWE-502", 80, (".py",)),
    "py_reduce_gadget":(r"def\s+__reduce__\s*\(", "CWE-502", 60, (".py",)),
    "py_jsonpickle":   (r"\bjsonpickle\.decode\s*\(", "CWE-502", 75, (".py",)),
    "go_gob":          (r"\bgob\.NewDecoder\s*\(", "CWE-502", 55, (".go",)),
    "java_readobject": (r"(\bnew\s+\w*ObjectInputStream\s*\(|\.readObject\s*\(|\bnew\s+XMLDecoder\s*\()", "CWE-502", 90, (".java",)),
    "ruby_marshal":    (r"\bMarshal\.load\s*\(", "CWE-502", 85, (".rb",)),
    "ruby_yaml":       (r"\bYAML\.(load|unsafe_load)\s*\(", "CWE-502", 70, (".rb",)),
    "dotnet_binfmt":   (r"\b(BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter|ObjectStateFormatter)\b", "CWE-502", 90, (".cs",)),
    "dotnet_jsontyped":(r"TypeNameHandling\s*\.\s*(All|Objects|Auto)", "CWE-502", 70, (".cs",)),
}
_SSRF = {
    "py_http":   (r"\b(requests|httpx|aiohttp|urllib\.request|urlopen)\b.*\b(get|post|put|request|Client|stream|urlopen)\b", "CWE-918", 50, (".py",)),
    "go_http":   (r"\b(http\.(Get|Post|Head)|http\.NewRequest|client\.Do)\s*\(", "CWE-918", 50, (".go",)),
    "java_http": (r"\b(HttpURLConnection|RestTemplate|WebClient|new\s+URL\s*\(|HttpClient)\b", "CWE-918", 45, (".java",)),
    "js_fetch":  (r"\b(fetch|axios|got|request)\s*\(", "CWE-918", 40, (".js", ".ts")),
}
_SSTI = {
    "jinja_fromstring":   (r"\b(render_template_string|Template\s*\(|from_string|Environment\s*\(.*\)\.from_string)\b", "CWE-1336", 55, (".py",)),
    "java_thymeleaf":     (r"\btemplateEngine\s*\.\s*process\s*\(", "CWE-1336", 55, (".java",)),
    "java_freemarker":    (r"\b(freemarker|new\s+Template\s*\(|cfg\.getTemplate\s*\()", "CWE-1336", 50, (".java",)),
    "java_velocity":      (r"\bVelocity(Engine)?\s*\.\s*(evaluate|mergeTemplate)\s*\(", "CWE-1336", 50, (".java",)),
    "go_template_exec":   (r"\btemplate\.(New|Must|Parse|ParseFiles|ParseGlob)\s*\(", "CWE-1336", 45, (".go",)),
}
_ZIPSLIP = {
    "py_extractall":  (r"\.(extractall|extract)\s*\(", "CWE-22", 55, (".py",)),
    "py_tarfile":     (r"\btarfile\.open\s*\(", "CWE-22", 45, (".py",)),
    "java_zipentry":  (r"\b(ZipInputStream|getNextEntry|ZipEntry|TarArchiveEntry)\b", "CWE-22", 50, (".java",)),
    "go_unzip":       (r"\b(zip\.OpenReader|tar\.NewReader)\s*\(", "CWE-22", 45, (".go",)),
}

# guards that, if present in the enclosing function, DEMOTE a finding
_SSRF_GUARD = re.compile(r"(?i)(allowlist|allow_list|whitelist|is_internal|is_private|validate_url|"
                         r"ssrf|block.?private|deny.?private|ipaddress|is_global|resolve.*validate|"
                         r"hostname.*allow|allowed_hosts?)")
_SSRF_REDIRECT = re.compile(r"(?i)(allow_redirects\s*=\s*True|follow.?redirect|setInstanceFollowRedirects\s*\(\s*true|CheckRedirect)")
_ZIP_GUARD = re.compile(r"(?i)(realpath|abspath|commonpath|commonprefix|startswith|is_within|"
                        r"\.\.|normpath.*startswith|sanitiz|safe_?join|canonical|getCanonicalPath|"
                        r"\.contains\(|resolve\(\)\.normalize)")
_REQ_PARAM = re.compile(r"(?i)(request|req\.|params|query|\.args|\.form|\.json|body|payload|getParameter|"
                        r"user_?input|@RequestParam|@PathVariable|c\.Query|c\.Param|r\.URL\.Query)")


@dataclass(slots=True)
class BugFinding:
    bug_class: str            # insecure_deserialization | ssrf | ssti | path_traversal_zipslip | auth_bypass
    detector: str
    cwe: str
    file: str
    lineno: int
    text: str
    score: int
    reachable_unauth: str     # "pre-auth-reachable" | "unknown"
    guard_present: bool
    request_tainted: bool
    evidence: list[str] = field(default_factory=list)


_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build",
              ".tools", "testdata", "vendor", "test", "tests"}


def _enclosing_window(lines: list[str], idx: int) -> str:
    """Approximate the enclosing function body around line idx (0-based) for guard context."""
    lo = max(0, idx - 40)
    hi = min(len(lines), idx + 40)
    return "\n".join(lines[lo:hi])


def _scan_group(root: str, group: dict, bug_class: str, frontier: set[str],
                guard_rx=None, escalate_rx=None) -> list[BugFinding]:
    out: list[BugFinding] = []
    # collect extensions for this group
    exts = tuple({e for (_r, _c, _w, es) in group.values() for e in es})
    compiled = {k: (re.compile(r), c, w, es) for k, (r, c, w, es) in group.items()}
    for path in iter_files(root, exts):
        parts = path.replace(os.sep, "/").split("/")
        if any(p in _SKIP_DIRS for p in parts):
            continue
        try:
            lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
        except OSError:
            continue
        rel = os.path.relpath(path, root)
        on_frontier = os.path.normpath(rel) in frontier
        for i, line in enumerate(lines):
            for det, (rx, cwe, w, es) in compiled.items():
                if not path.endswith(es):
                    continue
                if not rx.search(line):
                    continue
                window = _enclosing_window(lines, i)
                guard = bool(guard_rx.search(window)) if guard_rx else False
                req = bool(_REQ_PARAM.search(window))
                score = w
                ev = [f"{det} match: {line.strip()[:120]}"]
                if on_frontier:
                    score += 60; ev.append("in a pre-auth reachable file (frontier)")
                if req:
                    score += 20; ev.append("a request/param source is in the enclosing scope")
                if guard:
                    score -= 45; ev.append("a mitigating guard is in-scope (demoted)")
                if escalate_rx and escalate_rx.search(window):
                    score += 15; ev.append("escalation marker present (e.g. redirects followed)")
                out.append(BugFinding(
                    bug_class, det, cwe, rel, i + 1, line.strip()[:160], score,
                    "pre-auth-reachable" if on_frontier else "unknown", guard, req, ev))
    return out


def scan(root: str, frontier: set[str] | None = None) -> list[dict]:
    frontier = frontier or set()
    findings: list[BugFinding] = []
    findings += _scan_group(root, _DESER, "insecure_deserialization", frontier)
    findings += _scan_group(root, _SSRF, "ssrf", frontier, guard_rx=_SSRF_GUARD, escalate_rx=_SSRF_REDIRECT)
    findings += _scan_group(root, _SSTI, "ssti", frontier)
    findings += _scan_group(root, _ZIPSLIP, "path_traversal_zipslip", frontier, guard_rx=_ZIP_GUARD)
    findings.sort(key=lambda f: -f.score)
    return [asdict(f) for f in findings]


def auth_bypass_removals(root: str, target: str | None = None) -> list[dict]:
    """First-class auth-bypass findings: auth GUARDS removed across commit history.

    Reuses the guard-removal machinery (git pickaxe over auth-guard tokens on deletions).
    """
    import subprocess
    AUTH_GUARD_TOKENS = ["requireAuth", "require_auth", "isAuthenticated", "checkAuth",
                         "@PreAuthorize", "permitAll", "authenticate", "login_required",
                         "reqSignedIn", "ensureSignedIn", "authMiddleware", "VerifyToken",
                         "RequiresAuthentication", "@login_required"]

    def _git(*a):
        try:
            return subprocess.run(["git", "-C", root, *a], capture_output=True, text=True,
                                  errors="replace", timeout=120).stdout
        except (subprocess.TimeoutExpired, OSError):
            return ""

    out: list[dict] = []
    for tok in AUTH_GUARD_TOKENS:
        log = _git("log", "--pickaxe-regex", "-S", re.escape(tok), "--oneline", "-n", "6", "--", ".")
        for line in log.splitlines():
            if not line.strip():
                continue
            sha, _, subj = line.partition(" ")
            show = _git("show", "--unified=0", "--pretty=format:", sha)
            dels = len(re.findall(r"^-.*" + re.escape(tok), show, re.MULTILINE))
            adds = len(re.findall(r"^\+.*" + re.escape(tok), show, re.MULTILINE))
            if dels > adds:
                files = re.findall(r"^\+\+\+ b/(.+)$", show, re.MULTILINE)
                out.append({
                    "bug_class": "auth_bypass", "detector": "auth_guard_removed",
                    "cwe": "CWE-306", "file": files[0] if files else "-", "lineno": 0,
                    "text": f"auth guard '{tok}' net-removed", "related": sha[:12],
                    "score": 70, "reachable_unauth": "unknown", "guard_present": False,
                    "request_tainted": False,
                    "evidence": [f"commit {sha[:12]} ('{subj[:60]}') net-removed auth token '{tok}' "
                                 f"- candidate auth-bypass / guard regression (verify intent)."],
                })
    return out
