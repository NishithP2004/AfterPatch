"""Dependency / supply-chain analysis arm.

Static & local only -- NEVER installs or executes a target dependency. It:
  1. parses declared deps (requirements*.txt, pyproject.toml, uv.lock, poetry.lock,
     Pipfile.lock, setup.py/cfg) and resolves the transitive tree from lockfiles;
  2. builds the AST import graph of the target and links imports -> distributions,
     flagging declared-but-unused and imported-but-undeclared (phantom/confusable) deps;
  3. matches resolved package@version against OSV (api.osv.dev batch; degrades offline);
  4. runs supply-chain / malicious-code heuristics (typosquat, install-time code exec,
     non-PyPI/VCS sources, vendored dep source scanned with the existing sink scanner);
  5. feeds a 'supply-chain' signal class into the ranked report.
"""
from __future__ import annotations
import ast
import json
import os
import re
import sys
import urllib.request
import urllib.error
from dataclasses import dataclass, field, asdict

try:
    import tomllib  # py3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore

from .sinks import inventory as sink_inventory, SinkHit

# ---- top-level-import-name -> PyPI distribution name (common mismatches) ----
IMPORT_TO_DIST: dict[str, str] = {
    "yaml": "pyyaml", "bs4": "beautifulsoup4", "cv2": "opencv-python", "PIL": "pillow",
    "sklearn": "scikit-learn", "dotenv": "python-dotenv", "jwt": "pyjwt", "dateutil": "python-dateutil",
    "google": "google-api-core", "jose": "python-jose", "attr": "attrs", "OpenSSL": "pyopenssl",
    "redis": "redis", "httpx": "httpx", "fastapi": "fastapi", "pydantic": "pydantic",
    "openai": "openai", "litellm": "litellm", "orjson": "orjson", "aiohttp": "aiohttp",
    "grpc": "grpcio", "msgpack": "msgpack", "zmq": "pyzmq", "Crypto": "pycryptodome",
    "mcp": "mcp", "jinja2": "jinja2", "click": "click", "uvicorn": "uvicorn",
    "pkg_resources": "setuptools", "pkg-resources": "setuptools",
}

# Small embedded list of popular PyPI names for typosquat/confusable detection.
POPULAR_PKGS: frozenset[str] = frozenset({
    "requests", "urllib3", "numpy", "pandas", "boto3", "botocore", "setuptools", "pip",
    "wheel", "six", "python-dateutil", "pyyaml", "cryptography", "certifi", "idna",
    "charset-normalizer", "click", "flask", "django", "fastapi", "starlette", "pydantic",
    "sqlalchemy", "jinja2", "markupsafe", "httpx", "aiohttp", "openai", "anthropic",
    "litellm", "redis", "celery", "pytest", "scikit-learn", "scipy", "matplotlib",
    "pillow", "beautifulsoup4", "lxml", "tqdm", "rich", "typer", "uvicorn", "gunicorn",
    "pyjwt", "cffi", "protobuf", "grpcio", "tokenizers", "transformers", "torch",
    "python-dotenv", "tenacity", "orjson", "websockets", "google-auth", "tomli",
})

NONPYPI_SRC = re.compile(r"(git\+|https?://|ssh://|file:|\.git(@|$)|github\.com|/archive/)", re.IGNORECASE)
VENDOR_DIRS = ("vendor", "vendored", "_vendor", "third_party", "thirdparty", "3rdparty", "external", "_vendored")


@dataclass(slots=True)
class Package:
    name: str
    version: str | None = None
    direct: bool = False
    source_type: str = "registry"       # registry | git | url | path | unknown
    source_url: str | None = None
    deps: list[str] = field(default_factory=list)


@dataclass(slots=True)
class DepFinding:
    kind: str            # vuln | typosquat | install_exec | nonpypi_source | vendored_sink | phantom_import | unused_dep
    severity: str        # critical|high|medium|low|info
    package: str
    detail: str
    ref: str = ""
    file: str = ""
    lineno: int = 0
    cves: list[str] = field(default_factory=list)


# ---------------- normalization ----------------
def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _req_name(spec: str) -> str | None:
    s = spec.strip()
    if not s or s.startswith("#") or s.startswith("-"):
        return None
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", s)
    return norm(m.group(1)) if m else None


# ---------------- declared deps ----------------
def parse_declared(root: str) -> dict[str, dict]:
    """Return {norm_name: {raw, kind(main/optional/dev/build), file}} for DIRECT declared deps."""
    out: dict[str, dict] = {}

    def add(name: str | None, kind: str, file: str, raw: str):
        if name:
            out.setdefault(name, {"raw": raw.strip(), "kind": kind, "file": file})

    for fn in os.listdir(root) if os.path.isdir(root) else []:
        if re.match(r"requirements.*\.txt$", fn):
            for line in _read(os.path.join(root, fn)).splitlines():
                add(_req_name(line), "main", fn, line)

    py = os.path.join(root, "pyproject.toml")
    if os.path.exists(py) and tomllib:
        try:
            data = tomllib.loads(_read(py))
        except (tomllib.TOMLDecodeError, ValueError):
            data = {}
        proj = data.get("project", {})
        for spec in proj.get("dependencies", []) or []:
            add(_req_name(spec), "main", "pyproject.toml", spec)
        for grp, specs in (proj.get("optional-dependencies", {}) or {}).items():
            for spec in specs:
                add(_req_name(spec), f"optional:{grp}", "pyproject.toml", spec)
        for grp, specs in (data.get("dependency-groups", {}) or {}).items():
            for spec in specs if isinstance(specs, list) else []:
                if isinstance(spec, str):
                    add(_req_name(spec), f"group:{grp}", "pyproject.toml", spec)
        for spec in data.get("build-system", {}).get("requires", []) or []:
            add(_req_name(spec), "build", "pyproject.toml", spec)
        # poetry-style
        for spec in (data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}):
            if spec.lower() != "python":
                add(norm(spec), "main", "pyproject.toml", spec)

    setup_cfg = os.path.join(root, "setup.cfg")
    if os.path.exists(setup_cfg):
        txt = _read(setup_cfg)
        m = re.search(r"install_requires\s*=\s*(.+?)(\n\[|\n\w+\s*=|\Z)", txt, re.DOTALL)
        if m:
            for line in m.group(1).splitlines():
                add(_req_name(line), "main", "setup.cfg", line)
    return out


# ---------------- lockfile resolution (transitive tree) ----------------
def parse_lock(root: str, direct_names: set[str]) -> list[Package]:
    uv = os.path.join(root, "uv.lock")
    poetry = os.path.join(root, "poetry.lock")
    pipfile = os.path.join(root, "Pipfile.lock")
    if os.path.exists(uv) and tomllib:
        return _parse_uv(uv, direct_names)
    if os.path.exists(poetry) and tomllib:
        return _parse_poetry(poetry, direct_names)
    if os.path.exists(pipfile):
        return _parse_pipfile(pipfile, direct_names)
    return []


def _src_of(source) -> tuple[str, str | None]:
    if not isinstance(source, dict):
        return "unknown", None
    for k in ("git", "url", "path"):
        if k in source:
            return k, source[k]
    if "registry" in source:
        return "registry", source["registry"]
    return "unknown", None


def _parse_uv(path: str, direct_names: set[str]) -> list[Package]:
    try:
        data = tomllib.loads(_read(path))
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    pkgs: list[Package] = []
    for p in data.get("package", []):
        name = norm(p.get("name", ""))
        st, su = _src_of(p.get("source"))
        deps = [norm(d.get("name", "")) for d in (p.get("dependencies", []) or []) if isinstance(d, dict)]
        pkgs.append(Package(name, p.get("version"), name in direct_names, st, su, deps))
    return pkgs


def _parse_poetry(path: str, direct_names: set[str]) -> list[Package]:
    try:
        data = tomllib.loads(_read(path))
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    pkgs = []
    for p in data.get("package", []):
        name = norm(p.get("name", ""))
        st, su = _src_of(p.get("source")) if p.get("source") else ("registry", None)
        deps = [norm(k) for k in (p.get("dependencies", {}) or {}).keys()]
        pkgs.append(Package(name, p.get("version"), name in direct_names, st, su, deps))
    return pkgs


def _parse_pipfile(path: str, direct_names: set[str]) -> list[Package]:
    try:
        data = json.loads(_read(path))
    except json.JSONDecodeError:
        return []
    pkgs = []
    for section, direct in (("default", True), ("develop", False)):
        for name, meta in (data.get(section, {}) or {}).items():
            ver = (meta.get("version") or "").lstrip("=") if isinstance(meta, dict) else None
            st = "git" if isinstance(meta, dict) and "git" in meta else "registry"
            su = meta.get("git") if isinstance(meta, dict) else None
            pkgs.append(Package(norm(name), ver or None, norm(name) in direct_names or direct, st, su))
    return pkgs


# ---------------- import graph ----------------
def scan_imports(root: str) -> set[str]:
    tops: set[str] = set()
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tools",
            "tests", "test", "docs", "doc", "examples", "example", "cookbook", "e2e_testing"}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if not f.endswith(".py") or f.startswith("test_"):
                continue
            try:
                tree = ast.parse(_read(os.path.join(dp, f)))
            except (SyntaxError, ValueError):
                continue
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        tops.add(a.name.split(".")[0])
                elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                    tops.add(n.module.split(".")[0])
    return tops


def _local_top_modules(root: str) -> set[str]:
    """All module/package names defined anywhere in the repo (so first-party helper modules
    in subdirs aren't misreported as phantom third-party imports)."""
    local: set[str] = set()
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tools"}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        if "__init__.py" in files:
            local.add(os.path.basename(dp))
        for f in files:
            if f.endswith(".py"):
                local.add(f[:-3])
    # normalize both raw and hyphenated forms
    return local | {norm(x) for x in local}


def import_to_dist(top: str) -> str:
    return IMPORT_TO_DIST.get(top, norm(top))


def _satisfied(dist: str, known: set[str]) -> bool:
    """A top-level import is 'declared' if any known distribution matches it, allowing for
    namespace packages (azure-* provides `azure`, google-* provides `google`, backports.*)."""
    dn = dist.replace("-", "")
    for r in known:
        rn = r.replace("-", "")
        if r == dist or r.startswith(dist + "-") or dist.startswith(r + "-") or rn == dn:
            return True
    return False


# ---------------- OSV matching ----------------
def osv_batch(pkgs: list[Package], timeout: int = 25, enrich_cap: int = 40) -> list[DepFinding]:
    queries = [{"package": {"name": p.name, "ecosystem": "PyPI"}, "version": p.version}
               for p in pkgs if p.version and p.source_type == "registry"]
    if not queries:
        return []
    findings: list[DepFinding] = []
    try:
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps({"queries": queries}).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "patch-intel"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            results = json.loads(r.read().decode()).get("results", [])
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return [DepFinding("vuln", "info", "-",
                           "OSV offline: run `pip-audit` or re-run with network for known-vuln matching.")]
    enriched = 0
    for q, res in zip(queries, results):
        vulns = res.get("vulns", []) or []
        if not vulns:
            continue
        pname, pver = q["package"]["name"], q["version"]
        for v in vulns:
            vid = v.get("id", "")
            sev, fixed, summary = "medium", "", ""
            cves: list[str] = []
            if vid.upper().startswith("CVE-"):
                cves = [vid.upper()]
            if enriched < enrich_cap:
                det = _osv_detail(vid, timeout=timeout)
                enriched += 1
                if det:
                    sev = det[0] or sev
                    fixed = det[1]
                    summary = det[2]
                    cves = sorted(set(cves) | set(det[3]))
            findings.append(DepFinding(
                "vuln", sev, f"{pname}=={pver}",
                f"{summary or vid}" + (f" (fixed in {fixed})" if fixed else ""), ref=vid, cves=cves))
    return findings


def _osv_detail(vuln_id: str, timeout: int = 20):
    try:
        req = urllib.request.Request(f"https://api.osv.dev/v1/vulns/{vuln_id}",
                                     headers={"User-Agent": "patch-intel"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read().decode())
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None
    sev = ""
    for s in d.get("severity", []) or []:
        sev = _cvss_band(s.get("score", ""))
        break
    db = d.get("database_specific", {}) or {}
    if not sev and db.get("severity"):
        sev = str(db["severity"]).lower()
    fixed = ""
    for aff in d.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if ev.get("fixed"):
                    fixed = ev["fixed"]
    cves = sorted({a.upper() for a in d.get("aliases", []) or [] if a.upper().startswith("CVE-")})
    return (sev or "medium", fixed, (d.get("summary") or "")[:160], cves)


def _cvss_band(score: str) -> str:
    m = re.search(r"CVSS:3\.\d/.*?(?:/|$)", score)
    return "high" if "C:H" in score or "I:H" in score else ("medium" if score else "")


# ---------------- supply-chain heuristics ----------------
def _lev(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquats(pkgs: list[Package]) -> list[DepFinding]:
    out = []
    pop = POPULAR_PKGS
    for p in pkgs:
        n = p.name
        if n in pop:
            continue
        for popname in pop:
            if n != popname and _lev(n, popname) == 1:
                out.append(DepFinding("typosquat", "high", n,
                    f"name is edit-distance 1 from popular package '{popname}' (possible confusable/typosquat)",
                    ref=popname))
                break
    return out


def nonpypi_sources(pkgs: list[Package]) -> list[DepFinding]:
    out = []
    for p in pkgs:
        if p.source_type in ("git", "url", "path") or (p.source_url and NONPYPI_SRC.search(p.source_url or "")):
            if p.source_type == "registry" and (p.source_url or "").startswith("https://pypi.org"):
                continue
            out.append(DepFinding("nonpypi_source", "medium", p.name,
                f"dependency resolved from non-PyPI {p.source_type} source: {p.source_url}",
                ref=p.source_url or ""))
    return out


def install_exec(root: str) -> list[DepFinding]:
    """Flag setup.py (target's or vendored dep's) that executes code at install time."""
    out = []
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", ".venv", "node_modules", "__pycache__", ".tools"}]
        for f in files:
            if f != "setup.py":
                continue
            fp = os.path.join(dp, f)
            try:
                tree = ast.parse(_read(fp))
            except (SyntaxError, ValueError):
                continue
            rel = os.path.relpath(fp, root)
            for n in ast.walk(tree):
                if isinstance(n, ast.Call):
                    fn = _callname(n.func)
                    if fn in ("system", "exec", "eval", "check_output", "run", "Popen", "call", "urlopen", "check_call"):
                        out.append(DepFinding("install_exec", "high", rel.split(os.sep)[0],
                            f"setup.py calls {fn}(...) at import/install time (install-time code execution smell)",
                            file=rel, lineno=getattr(n, "lineno", 0)))
                if isinstance(n, ast.ClassDef):
                    bases = {_callname(b) for b in n.bases}
                    if bases & {"install", "develop", "build_py", "egg_info"}:
                        out.append(DepFinding("install_exec", "medium", rel.split(os.sep)[0],
                            f"setup.py defines custom cmdclass '{n.name}' (overrides install step)",
                            file=rel, lineno=n.lineno))
    return out


def vendored_sinks(root: str) -> tuple[list[DepFinding], list[SinkHit]]:
    """If dep source is bundled in the tree (vendor dirs), scan it with the sink scanner."""
    out: list[DepFinding] = []
    all_hits: list[SinkHit] = []
    for dp, dirs, files in os.walk(root):
        for d in list(dirs):
            if d.lower() in VENDOR_DIRS:
                vd = os.path.join(dp, d)
                hits = sink_inventory(root, os.path.relpath(vd, root))
                all_hits.extend(hits)
                for h in hits:
                    if h.weight >= 70:  # os_command / eval / deser / dynamic import
                        out.append(DepFinding("vendored_sink", "high", os.path.relpath(vd, root),
                            f"{h.sink_type} sink inside vendored/bundled dependency code: {h.text[:80]}",
                            file=h.file, lineno=h.lineno))
    return out, all_hits


# ---------------- orchestration ----------------
def _read(path: str) -> str:
    try:
        return open(path, encoding="utf-8", errors="ignore").read()
    except OSError:
        return ""


def _callname(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def analyze(root: str, use_osv: bool = True) -> dict:
    declared = parse_declared(root)
    direct_names = set(declared.keys())
    resolved = parse_lock(root, direct_names)
    resolved_names = {p.name for p in resolved}

    # import graph
    imported_tops = scan_imports(root)
    local = _local_top_modules(root)
    stdlib = set(getattr(sys, "stdlib_module_names", set()))
    imported_dists = {import_to_dist(t) for t in imported_tops
                      if t not in stdlib and t not in local and norm(t) not in local and not t.startswith("_")}

    # declared-but-unused (direct deps never imported) and imported-but-undeclared
    known = resolved_names | direct_names
    unused = sorted(d for d in direct_names if d not in imported_dists
                    and not declared[d]["kind"].startswith(("build", "group", "optional"))
                    and not _satisfied(d, imported_dists))
    phantom = sorted(d for d in imported_dists if not _satisfied(d, known) and len(d) > 1)

    findings: list[DepFinding] = []
    findings += typosquats(resolved or [Package(n) for n in direct_names])
    findings += nonpypi_sources(resolved)
    findings += install_exec(root)
    vfind, vhits = vendored_sinks(root)
    findings += vfind
    for d in unused:
        findings.append(DepFinding("unused_dep", "low", d, "declared direct dependency is never imported (static view)"))
    for d in phantom:
        findings.append(DepFinding("phantom_import", "medium", d,
            "module imported but not found among declared/resolved deps (phantom/confusable/undeclared)"))
    vulns: list[DepFinding] = []
    if use_osv:
        vulns = osv_batch(resolved)
        findings += vulns

    direct = sum(1 for p in resolved if p.direct)
    return {
        "declared_direct": len(direct_names),
        "resolved_total": len(resolved),
        "resolved_direct": direct,
        "resolved_transitive": len(resolved) - direct,
        "lockfile_used": _lock_name(root),
        "imported_top_modules": sorted(imported_tops),
        "unused_declared": unused,
        "phantom_imports": phantom,
        "vulnerable_packages": [asdict(f) for f in vulns if f.package != "-"],
        "osv_status": ("offline" if any(f.severity == "info" and "offline" in f.detail for f in vulns) else "ok") if use_osv else "skipped",
        "suspicious": [asdict(f) for f in findings if f.kind in
                       ("typosquat", "install_exec", "nonpypi_source", "vendored_sink")],
        "findings": [asdict(f) for f in findings],
        "packages": [asdict(p) for p in resolved],
        "vendored_sink_hits": [asdict(h) for h in vhits],
    }


def _lock_name(root: str) -> str | None:
    for f in ("uv.lock", "poetry.lock", "Pipfile.lock"):
        if os.path.exists(os.path.join(root, f)):
            return f
    return None


# ---- reachability cross-link: rank vulnerable deps by whether a PRE-AUTH file imports them ----
def per_file_imports(root: str) -> dict[str, set[str]]:
    """Map each .py file -> set of top-level modules it imports (absolute imports only)."""
    import ast as _ast
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".tools"}
    out: dict[str, set[str]] = {}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if not f.endswith(".py"):
                continue
            fp = os.path.join(dp, f)
            try:
                tree = _ast.parse(open(fp, encoding="utf-8", errors="ignore").read())
            except (OSError, SyntaxError, ValueError):
                continue
            tops: set[str] = set()
            for n in _ast.walk(tree):
                if isinstance(n, _ast.Import):
                    for a in n.names:
                        tops.add(a.name.split(".")[0])
                elif isinstance(n, _ast.ImportFrom):
                    if n.module and (n.level or 0) == 0:
                        tops.add(n.module.split(".")[0])
            out[os.path.relpath(fp, root)] = tops
    return out


def crosslink_reachability(root: str, vuln_dicts: list[dict], pre_auth_files,
                           use_network: bool = True) -> list[dict]:
    """Enrich OSV vuln findings with which files import the vulnerable dist, flagging those
    that are PRE-AUTH route files, AND with exploit-likelihood (EPSS + CISA-KEV).

    A known-vulnerable dependency imported from an unauthenticated request path is far more
    dangerous than one buried in a build script; among those, a known-exploited (KEV) or
    high-EPSS CVE is the one to look at first. The composite rank is:

        composite = reachability_score (0/40/100)  +  exploit_priority (0-100, EPSS/KEV)
    """
    from . import intel
    pf = per_file_imports(root)
    dist_to_files: dict[str, set[str]] = {}
    for fpath, tops in pf.items():
        for t in tops:
            dist = norm(import_to_dist(t))
            dist_to_files.setdefault(dist, set()).add(fpath)
    pre_auth_files = set(pre_auth_files or [])

    # gather all CVEs across findings and enrich once (batched, offline-safe)
    all_cves: set[str] = set()
    for v in vuln_dicts:
        all_cves.update(c.upper() for c in (v.get("cves") or []))
    epss_kev = intel.enrich_cves(sorted(all_cves), use_network=use_network) if all_cves else {}

    out = []
    for v in vuln_dicts:
        pkg = norm(v.get("package", "").split("==")[0].split(" ")[0])
        files = dist_to_files.get(pkg, set())
        pa = sorted(files & pre_auth_files)
        e = dict(v)
        e["importing_file_count"] = len(files)
        e["importing_files"] = sorted(files)[:15]
        e["reachable_preauth"] = bool(pa)
        e["preauth_importers"] = pa[:15]
        e["reachability_score"] = 100 if pa else (40 if files else 0)
        # exploit-likelihood: best (max) priority across this finding's CVEs
        cves = [c.upper() for c in (v.get("cves") or [])]
        best = max((epss_kev.get(c, {}) for c in cves),
                   key=lambda info: intel.priority_of(info), default={})
        e["exploit_priority"] = intel.priority_of(best)
        e["kev"] = bool(best.get("kev"))
        e["epss"] = best.get("epss")
        e["epss_percentile"] = best.get("percentile")
        e["composite_rank"] = round(e["reachability_score"] + e["exploit_priority"], 2)
        out.append(e)
    out.sort(key=lambda d: (d["composite_rank"], d["reachability_score"]), reverse=True)
    return out
