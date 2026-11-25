"""CVE -> fixing-commit -> sink corpus builder.

Sources (best-effort, each degrades gracefully offline):
  1. git history: commits whose message matches security/fix/CVE/GHSA patterns.
  2. GitHub Security Advisories API (unauthenticated; honors GITHUB_TOKEN if set).
  3. repo SECURITY.md / CHANGELOG presence + advisory references.

For each fixing commit it records the touched files and the functions/sinks changed
(parsed from the diff). Output is a structured JSON corpus.
"""
from __future__ import annotations
import json
import os
import re
import subprocess
import urllib.request
import urllib.error
from dataclasses import dataclass, field, asdict

from .sinks import SINK_PATTERNS

SEC_MSG = re.compile(
    r"\b(cve-\d{4}-\d+|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|security|vuln|exploit|"
    r"ssrf|rce|injection|traversal|deserial|sanitiz|unsafe|auth bypass|bypass|hardening)\b",
    re.IGNORECASE,
)
FUNC_IN_HUNK = re.compile(r"^@@.*@@\s*(?:async\s+)?def\s+(\w+)", re.MULTILINE)
DEF_ADDED = re.compile(r"^[+-]\s*(?:async\s+)?def\s+(\w+)", re.MULTILINE)


@dataclass(slots=True)
class CorpusEntry:
    source: str              # "git" | "gh-advisory"
    ident: str               # commit sha or GHSA id
    title: str
    commits: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    sinks: list[str] = field(default_factory=list)
    url: str = ""


def _git(root: str, *args: str, timeout: int = 120) -> str:
    try:
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, errors="replace",
                              timeout=timeout).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def _diff_sinks(diff: str) -> list[str]:
    found = set()
    for sink, (pat, _w, _c) in SINK_PATTERNS.items():
        if re.search(pat, diff):
            found.add(sink)
    return sorted(found)


def from_git(root: str, max_commits: int = 400) -> list[CorpusEntry]:
    # Scan the FULL commit log for security-shaped subjects (one cheap call), but cap the
    # EXPENSIVE per-commit `git show` diff parse at max_commits. This lets a history sweep reach
    # old security fixes in large repos (e.g. Airflow ~43k commits) without a show per commit.
    log = _git(root, "log", "--pretty=format:%H%x1f%s", timeout=300)
    entries: list[CorpusEntry] = []
    count = 0
    for line in log.splitlines():
        if "\x1f" not in line:
            continue
        sha, subj = line.split("\x1f", 1)
        if not SEC_MSG.search(subj):
            continue
        if count >= max_commits:
            break
        count += 1
        show = _git(root, "show", "--unified=0", "--pretty=format:", sha)
        files = sorted(set(re.findall(r"^\+\+\+ b/(.+)$", show, re.MULTILINE)))
        funcs = sorted(set(FUNC_IN_HUNK.findall(show)) | set(DEF_ADDED.findall(show)))
        entries.append(CorpusEntry("git", sha[:12], subj.strip(), [sha[:12]],
                                   files[:30], funcs[:30], _diff_sinks(show)))
    return entries


def _repo_slug(root: str) -> str | None:
    url = _git(root, "config", "--get", "remote.origin.url").strip()
    m = re.search(r"github\.com[:/]([^/]+/[^/.]+)", url)
    return m.group(1) if m else None


def from_github_advisories(root: str, slug: str | None = None, timeout: int = 20) -> list[CorpusEntry]:
    slug = slug or _repo_slug(root)
    if not slug:
        return []
    url = f"https://api.github.com/repos/{slug}/security-advisories?per_page=100&state=published"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                               "User-Agent": "patch-intel"})
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return []
    entries: list[CorpusEntry] = []
    for adv in data if isinstance(data, list) else []:
        cves = [adv.get("cve_id")] if adv.get("cve_id") else []
        ident = adv.get("ghsa_id") or (cves[0] if cves else "unknown")
        entries.append(CorpusEntry(
            "gh-advisory", ident, adv.get("summary", "")[:200], [],
            [], [], [], adv.get("html_url", "")))
    return entries


def from_hexbrain(weakness_classes, per_class: int = 6, use_network: bool = True) -> list[dict]:
    """HexBrain corpus arm (open data, no key): real-world discovery narratives for a set of
    weakness classes, behind the same pluggable interface as from_git/from_github_advisories.

    Returns CorpusEntry-shaped dicts (source="hexbrain"). Degrades to [] offline. Accepts our
    sink_type names or HexBrain class slugs.
    """
    from . import intel
    out: list[dict] = []
    for wc in (weakness_classes or []):
        out += intel.from_hexbrain(vuln_class=wc, limit=per_class, use_network=use_network)
    return out


def build(root: str, max_commits: int = 400, use_github: bool = True,
          hexbrain_classes=None, use_network: bool = True) -> dict:
    git_entries = from_git(root, max_commits=max_commits)
    gh_entries = from_github_advisories(root) if (use_github and use_network) else []
    hb = from_hexbrain(hexbrain_classes, use_network=use_network) if hexbrain_classes else []
    return {
        "repo": _repo_slug(root),
        "head": _git(root, "rev-parse", "HEAD").strip()[:12],
        "git_security_commits": [asdict(e) for e in git_entries],
        "github_advisories": [asdict(e) for e in gh_entries],
        "hexbrain_narratives": hb,
        "has_security_md": any(os.path.exists(os.path.join(root, p))
                               for p in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")),
    }
