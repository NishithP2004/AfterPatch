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

# ---- per-language sink rule sets (regex; weight: RCE/mem-corruption highest) ----
LANG_SINK_PATTERNS: dict[str, dict[str, tuple[str, int, str]]] = {
    "python": SINK_PATTERNS,
    "c": {
        "os_command":   (r"\b(system|popen|execl|execle|execlp|execv|execve|execvp|posix_spawn)\s*\(", 100, "CWE-78"),
        "mem_unsafe":   (r"\b(strcpy|strcat|sprintf|vsprintf|gets|stpcpy)\s*\(", 90, "CWE-787"),
        "mem_copy":     (r"\b(memcpy|memmove|alloca|bcopy|ngx_memcpy|ngx_cpymem|ngx_copy|apr_cpystrn|g_memmove)\s*\(", 70, "CWE-787"),
        "custom_fmt":   (r"\b(ngx_sprintf|ngx_snprintf|ngx_vslprintf|apr_snprintf|evbuffer_add_printf)\s*\(", 55, "CWE-134"),
        "format_str":   (r"\b(printf|fprintf|snprintf|syslog)\s*\([^,)]*\)", 55, "CWE-134"),
        "int_scan":     (r"\b(scanf|sscanf|fscanf)\s*\(", 45, "CWE-20"),
        "unsafe_free":  (r"\b(free|realloc)\s*\(", 25, "CWE-416"),
    },
    "go": {
        "os_command":   (r"\b(exec\.Command|exec\.CommandContext|os\.StartProcess|syscall\.(Exec|ForkExec))\s*\(", 100, "CWE-78"),
        # SSTI: scope strictly to the text/html template package (NOT url.Parse/flag.Parse/etc.)
        "ssti":         (r"\btemplate\.(New|Must|Parse|ParseFiles|ParseGlob|ParseFS)\s*\(", 50, "CWE-1336"),
        "sql_raw":      (r"\b(db|tx)\.(Query|Exec|QueryRow)\s*\(\s*(fmt\.Sprintf|\"[^\"]*\+)", 45, "CWE-89"),
        "ssrf_http":    (r"\b(http\.(Get|Post|Head)|http\.NewRequest|client\.Do)\s*\(", 50, "CWE-918"),
        "path_trav":    (r"\b(os\.Open|os\.ReadFile|ioutil\.ReadFile|filepath\.Join)\s*\(", 40, "CWE-22"),
        "unsafe_ptr":   (r"\bunsafe\.Pointer\b", 35, "CWE-119"),
        # type-safe decoders: NOT code-exec in Go. Kept as a low-severity informational class.
        "unmarshal":    (r"\b(gob\.NewDecoder|yaml\.Unmarshal|json\.Unmarshal|json\.NewDecoder)\s*\(", 15, "CWE-502"),
    },
    "java": {
        # require CALL syntax, not the bare class name (excludes the string literal "ProcessBuilder")
        "os_command":   (r"(Runtime\.getRuntime\(\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\s*\()", 100, "CWE-78"),
        # deser SINKS only: a stream construction or a .readObject()/.readUnshared() CALL
        # (a class's own `private void readObject(ObjectInputStream)` has no leading dot, so it is excluded)
        "unsafe_deser": (r"(\bnew\s+\w*ObjectInputStream\s*\(|\bnew\s+XMLDecoder\s*\(|\.readObject\s*\(|\.readUnshared\s*\()", 90, "CWE-502"),
        "code_eval":    (r"(ScriptEngine\w*\s*\.\s*eval\s*\(|\bnew\s+GroovyShell\b|SpelExpressionParser|Expression\w*\s*\.\s*getValue\s*\()", 85, "CWE-94"),
        "reflection":   (r"(Class\.forName\s*\(|\.newInstance\s*\(|\.getDeclaredMethod\s*\(|\.getMethod\s*\()", 60, "CWE-470"),
        # scope JNDI to a Context-typed receiver .lookup( (excludes lookupMap.get / MethodHandles.lookup)
        "jndi":         (r"(\b\w*[Cc]ontext\s*\.\s*lookup\s*\(|\bnew\s+Initial(Dir)?Context\b|@Value\(\"\$\{jndi)", 80, "CWE-74"),
        "sql_raw":      (r"\b(Statement|createStatement|\.execute(Query|Update)?)\s*\([^)]*\+", 45, "CWE-89"),
        "ssti":         (r"\b(TemplateEngine|freemarker|velocity|Thymeleaf)\b", 50, "CWE-1336"),
        "ssrf_http":    (r"\b(HttpURLConnection|RestTemplate|WebClient|URL\s*\()", 45, "CWE-918"),
    },
}

EXT_TO_LANG_SINKS = {".py": "python", ".go": "go", ".c": "c", ".h": "c", ".cc": "c",
                     ".cpp": "c", ".cxx": "c", ".hpp": "c", ".java": "java"}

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


# file-extension globs per language (used by rg + python fallback scanners)
LANG_GLOBS = {
    "python": ("*.py",),
    "go": ("*.go",),
    "c": ("*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp"),
    "java": ("*.java",),
}


def inventory(root: str, subdir: str = "", langs: list[str] | None = None) -> list[SinkHit]:
    """Scan for dangerous sinks across one or more languages.

    langs defaults to ["python"] for backward compatibility. Pass the languages detected
    in the repo (patchintel.langs.detect_languages) for multi-language targets.
    """
    base = os.path.join(root, subdir) if subdir else root
    langs = langs or ["python"]
    hits: list[SinkHit] = []
    for lang in langs:
        patterns = LANG_SINK_PATTERNS.get(lang)
        globs = LANG_GLOBS.get(lang)
        if not patterns or not globs:
            continue
        if _rg_available():
            hits += _rg_scan(base, root, patterns, globs)
        else:
            hits += _py_scan(base, root, patterns, globs)
    return hits


def _rg_scan(base, root, patterns, globs):
    hits: list[SinkHit] = []
    glob_args = []
    for g in globs:
        glob_args += ["-g", g]
    for sink, (pat, weight, cwe) in patterns.items():
        try:
            proc = subprocess.run(
                ["rg", "-n", "--no-heading", *glob_args,
                 "-g", "!*/test*", "-g", "!*/.venv/*", "-g", "!*/vendor/*",
                 "-g", "!*/node_modules/*", pat, base],
                capture_output=True, text=True, timeout=180,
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


def _py_scan(base, root, patterns, globs):
    exts = tuple(g.lstrip("*") for g in globs)
    compiled = {k: (re.compile(v[0]), v[1], v[2]) for k, v in patterns.items()}
    hits: list[SinkHit] = []
    for dp, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "node_modules", "__pycache__", "test", "tests", "vendor"}]
        for f in files:
            if not f.endswith(exts):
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
