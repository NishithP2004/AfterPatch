"""Incomplete-patch / regression / variant detector.

For each historical security fix in the corpus:
  (a) sibling/variant call-sites: the same dangerous sink/function used elsewhere that
      the fix did NOT touch;
  (b) denylist/guard patches that only partially cover (heuristic: guard fns that compare
      against a hardcoded constant collection, and nested-descent that is single-level);
  (c) regressions: a security fix whose touched function/sink still (or again) matches a
      dangerous pattern at HEAD, or whose guard lines were later removed.
"""
from __future__ import annotations
import os
import re
import subprocess
from dataclasses import dataclass, asdict

from .sinks import SINK_PATTERNS

GUARD_NAME = re.compile(r"(is_.*safe|.*sanitiz|.*validate|.*_check|is_allowed|is_.*valid|_banned|denylist|blocklist|allowlist)", re.IGNORECASE)
CONST_COLLECTION = re.compile(r"(frozenset|set|tuple|list)\s*\(|=\s*[\(\[\{]")
SINGLE_LEVEL = re.compile(r"single.?level|non.?recursive|rather than recursion", re.IGNORECASE)


@dataclass(slots=True)
class VariantFinding:
    kind: str                 # "sibling_callsite" | "denylist_guard" | "regression"
    sink_type: str
    related_fix: str
    file: str
    lineno: int
    text: str
    rationale: str


def _git(root: str, *a: str) -> str:
    try:
        return subprocess.run(["git", "-C", root, *a], capture_output=True, text=True, errors="replace", timeout=120).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def sibling_callsites(root: str, corpus: dict, all_sink_hits: list) -> list[VariantFinding]:
    """Sinks of a type that a past fix touched, now present in files the fix did NOT change."""
    out: list[VariantFinding] = []
    for entry in corpus.get("git_security_commits", []):
        fixed_files = set(entry.get("files", []))
        for sink in entry.get("sinks", []):
            for h in all_sink_hits:
                if h.sink_type == sink and h.file not in fixed_files:
                    out.append(VariantFinding(
                        "sibling_callsite", sink, entry["ident"], h.file, h.lineno, h.text,
                        f"{sink} sink outside the files touched by security fix {entry['ident']} "
                        f"('{entry['title'][:60]}') - candidate unpatched variant."))
    # Dedup and cap (keep the strongest, highest-weight sinks first).
    seen = set()
    uniq = []
    for f in sorted(out, key=lambda x: -SINK_PATTERNS.get(x.sink_type, ("", 0, ""))[1]):
        k = (f.file, f.lineno, f.sink_type)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq[:200]


def denylist_guards(root: str) -> list[VariantFinding]:
    """Guard functions that enforce a denylist/allowlist against a constant collection,
    especially with explicit single-level (non-recursive) descent -> classic incomplete coverage."""
    out: list[VariantFinding] = []
    skip = {".git", ".venv", "node_modules", "__pycache__", "test", "tests"}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if not f.endswith(".py"):
                continue
            fp = os.path.join(dp, f)
            try:
                src = open(fp, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for m in re.finditer(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(", src, re.MULTILINE):
                name = m.group(1)
                if not GUARD_NAME.search(name):
                    continue
                start = m.start()
                body = src[start:start + 2500]
                has_denylist = bool(re.search(r"banned|denylist|blocklist|not in|in \(|\.get\(", body))
                single = bool(SINGLE_LEVEL.search(body)) or ("for " in body and "nested" in body.lower())
                if has_denylist:
                    lno = src[:start].count("\n") + 1
                    rationale = "denylist/allowlist guard against a fixed set"
                    if single:
                        rationale += "; appears to descend only one level into nested structures (doubly-nested bypass candidate)"
                    out.append(VariantFinding("denylist_guard", "guard", "-",
                                              os.path.relpath(fp, root), lno, name + "(...)", rationale))
    return out[:100]


def regressions(root: str, corpus: dict) -> list[VariantFinding]:
    """A security fix touched a function; does a dangerous sink still match inside that
    function's file at HEAD (fix possibly incomplete / reintroduced)?"""
    out: list[VariantFinding] = []
    for entry in corpus.get("git_security_commits", [])[:150]:
        for fpath in entry.get("files", []):
            abs_f = os.path.join(root, fpath)
            if not (fpath.endswith(".py") and os.path.exists(abs_f)):
                continue
            try:
                src = open(abs_f, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for sink in entry.get("sinks", []):
                pat = SINK_PATTERNS.get(sink)
                if pat and re.search(pat[0], src):
                    m = re.search(pat[0], src)
                    lno = src[:m.start()].count("\n") + 1 if m else 0
                    out.append(VariantFinding(
                        "regression", sink, entry["ident"], fpath, lno,
                        (m.group(0) if m else "")[:120],
                        f"security fix {entry['ident']} touched this file for a {sink} issue, "
                        f"yet a {sink} sink still matches at HEAD - verify the fix is complete / not regressed."))
    seen, uniq = set(), []
    for f in out:
        k = (f.file, f.sink_type, f.related_fix)
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq[:100]


def analyze(root: str, corpus: dict, all_sink_hits: list) -> list[dict]:
    findings = (sibling_callsites(root, corpus, all_sink_hits)
                + denylist_guards(root)
                + regressions(root, corpus))
    return [asdict(f) for f in findings]
