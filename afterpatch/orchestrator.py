"""Tier 3.6 - cross-repo orchestrator + dedup.

Runs a queue of (repo, pinned-ref) targets into ONE findings DB, deduplicated by a
NORMALIZED fingerprint of each sink's context so the same vulnerable pattern seen in many
repos (or many times in one repo) collapses to a single finding with all its locations.
Also a diff-over-time monitor: re-scan HEAD vs a last-seen ref and surface only what is NEW
(new pre-auth sinks) or REMOVED (removed guards).

STATIC/LOCAL ONLY. Reads repos on disk, uses `git worktree` for read-only ref checkouts, and
writes a local JSON DB. Never touches a live system or a remote.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, asdict, field

from . import sinks as sinks_mod
from .langs import detect_languages

# ---- normalized fingerprint of a sink's code context (a light AST-ish normalization) -----------
_STR = re.compile(r"""("([^"\\]|\\.)*"|'([^'\\]|\\.)*'|`([^`\\]|\\.)*`)""")
_NUM = re.compile(r"\b\d+(\.\d+)?\b")
_WS = re.compile(r"\s+")
_COMMENT = re.compile(r"(#.*$|//.*$)")


def normalize_context(text: str) -> str:
    """Collapse cosmetic differences: strip comments, string literals -> S, numbers -> N, squeeze
    whitespace. Keeps call structure (identifiers, punctuation, operators) so os.system(a) and
    os.system(b) normalize equal, but os.system(..) and subprocess.run(..) stay distinct."""
    t = _COMMENT.sub("", text)
    t = _STR.sub("S", t)
    t = _NUM.sub("N", t)
    t = _WS.sub(" ", t).strip()
    return t


def fingerprint(sink_type: str, cwe: str, text: str) -> str:
    return hashlib.sha256(f"{sink_type}|{cwe}|{normalize_context(text)}".encode()).hexdigest()[:16]


@dataclass(slots=True)
class Location:
    repo: str
    ref: str
    file: str
    lineno: int


@dataclass(slots=True)
class DedupFinding:
    fingerprint: str
    sink_type: str
    cwe: str
    normalized: str
    weight: int
    locations: list = field(default_factory=list)  # list[Location-as-dict]

    @property
    def count(self) -> int:
        return len(self.locations)


class FindingsDB:
    """Cross-repo findings keyed by normalized-context fingerprint."""

    def __init__(self, path: str | None = None):
        self.path = path
        self.findings: dict[str, DedupFinding] = {}
        if path and os.path.exists(path):
            try:
                raw = json.load(open(path))
                for fp, d in raw.get("findings", {}).items():
                    self.findings[fp] = DedupFinding(**d)
            except (OSError, ValueError, TypeError):
                pass

    def add_hit(self, repo: str, ref: str, hit) -> None:
        fp = fingerprint(hit.sink_type, hit.cwe, hit.text)
        loc = asdict(Location(repo, ref, hit.file, hit.lineno))
        if fp not in self.findings:
            self.findings[fp] = DedupFinding(fp, hit.sink_type, hit.cwe,
                                             normalize_context(hit.text), hit.weight, [])
        rec = self.findings[fp]
        if loc not in rec.locations:
            rec.locations.append(loc)
        rec.weight = max(rec.weight, hit.weight)

    def save(self) -> str:
        if not self.path:
            return ""
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        with open(self.path, "w") as f:
            json.dump({"findings": {k: asdict(v) for k, v in self.findings.items()}}, f, indent=2)
        return self.path

    def summary(self) -> dict:
        items = sorted(self.findings.values(), key=lambda r: (-r.weight, -r.count))
        return {
            "unique_findings": len(items),
            "total_locations": sum(r.count for r in items),
            "cross_repo": sum(1 for r in items if len({l["repo"] for l in r.locations}) > 1),
            "findings": [{**asdict(r), "count": r.count, "repos": sorted({l["repo"] for l in r.locations})}
                         for r in items],
        }


def _ref_label(repo: str) -> str:
    try:
        return subprocess.run(["git", "-C", repo, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True, timeout=20).stdout.strip() or "HEAD"
    except (OSError, subprocess.SubprocessError):
        return "HEAD"


def scan_many(targets: list, db_path: str | None = None) -> dict:
    """targets: list of (repo, ref) or repo strings. Scans each into one deduped DB.
    `ref` is recorded for provenance; the repo is scanned as-is on disk (pin it beforehand)."""
    db = FindingsDB(db_path)
    scanned = []
    for t in targets:
        repo, ref = (t if isinstance(t, (tuple, list)) else (t, None))
        if not os.path.isdir(repo):
            scanned.append({"repo": repo, "error": "not a directory"})
            continue
        ref = ref or _ref_label(repo)
        langs = sorted(detect_languages(repo)) or ["python"]
        hits = sinks_mod.inventory(repo, langs=langs)
        for h in hits:
            db.add_hit(repo, ref, h)
        scanned.append({"repo": repo, "ref": ref, "hits": len(hits), "langs": langs})
    db.save()
    return {"scanned": scanned, "db": db.summary(), "db_path": db_path}


# ---------------------------------------------------------------- diff-over-time monitor --------
def _worktree_scan(repo: str, ref: str) -> dict:
    """Checkout `ref` into a throwaway worktree, inventory sinks, return {fingerprint: hit-dict}."""
    with tempfile.TemporaryDirectory(prefix="pi-wt-") as wt:
        try:
            subprocess.run(["git", "-C", repo, "worktree", "add", "--detach", wt, ref],
                           capture_output=True, text=True, timeout=120, check=True)
        except (OSError, subprocess.SubprocessError) as e:
            return {"_error": str(e)}
        try:
            langs = sorted(detect_languages(wt)) or ["python"]
            out = {}
            for h in sinks_mod.inventory(wt, langs=langs):
                out[fingerprint(h.sink_type, h.cwe, h.text)] = {
                    "sink_type": h.sink_type, "cwe": h.cwe, "file": h.file,
                    "lineno": h.lineno, "text": h.text, "weight": h.weight}
            return out
        finally:
            subprocess.run(["git", "-C", repo, "worktree", "remove", "--force", wt],
                           capture_output=True, text=True, timeout=60)


def diff_over_time(repo: str, old_ref: str, new_ref: str = "HEAD") -> dict:
    """Surface only what changed between two refs: NEW sinks (appeared) and REMOVED sinks (gone,
    i.e. a guard/sink was removed). Fingerprint-based so line-shift churn is ignored."""
    old = _worktree_scan(repo, old_ref)
    new = _worktree_scan(repo, new_ref)
    if "_error" in old or "_error" in new:
        return {"error": old.get("_error") or new.get("_error")}
    new_sinks = [new[fp] for fp in new if fp not in old]
    removed = [old[fp] for fp in old if fp not in new]
    return {
        "repo": repo, "old_ref": old_ref, "new_ref": new_ref,
        "new_sinks": sorted(new_sinks, key=lambda d: -d["weight"]),
        "removed_sinks": sorted(removed, key=lambda d: -d["weight"]),
        "new_count": len(new_sinks), "removed_count": len(removed),
    }
