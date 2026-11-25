"""Tier 3.7 - triage polish.

Three layers on top of the ranked findings:
  1. CONFIDENCE TIERS with explicit evidence: proven-flow | frontier-file-only | regex-only.
  2. KNOWN-FALSE-LEAD auto-demotions (patchintel/rules/false-leads.json): recurring non-bugs
     (Fluent Bit in_exec by-design, guard-removed generic tokens, vLLM csrc/ C-kernel over-flag,
     test/fixture code) are demoted with a stated reason so they stop crowding the top.
  3. CORPUS-MATCH signal: boost a finding whose file/sink matches a known public PoC / HackerOne
     report in the built corpus (EPSS/KEV weighting already live elsewhere).

STATIC/LOCAL ONLY: pure scoring over in-memory findings + local rule/corpus files.
"""
from __future__ import annotations
import fnmatch
import json
import os
import re
from dataclasses import dataclass, field

_RULES_PATH = os.path.join(os.path.dirname(__file__), "rules", "false-leads.json")

# confidence tiers (ordered strongest -> weakest)
PROVEN_FLOW = "proven-flow"
FRONTIER_ONLY = "frontier-file-only"
REGEX_ONLY = "regex-only"
_TIER_RANK = {PROVEN_FLOW: 3, FRONTIER_ONLY: 2, REGEX_ONLY: 1}


def load_false_leads(path: str | None = None) -> list[dict]:
    p = path or _RULES_PATH
    try:
        return json.load(open(p)).get("rules", [])
    except (OSError, ValueError):
        return []


def confidence_tier(file: str, lineno: int, *, flow_sinks: set | None = None,
                    frontier_files: set | None = None) -> dict:
    """Classify a finding's confidence from the evidence available.
    flow_sinks: set of (file, lineno) that are the terminus of a proven taint path.
    frontier_files: set of files reachable pre-auth (the frontier)."""
    flow_sinks = flow_sinks or set()
    frontier_files = frontier_files or set()
    ev = []
    if (file, lineno) in flow_sinks or file in getattr(flow_sinks, "_files", set()):
        return {"tier": PROVEN_FLOW, "rank": 3,
                "evidence": [f"taint flow reaches sink at {file}:{lineno}"]}
    if file in frontier_files:
        ev.append(f"{file} is in the pre-auth frontier (reachable without auth)")
        return {"tier": FRONTIER_ONLY, "rank": 2, "evidence": ev}
    return {"tier": REGEX_ONLY, "rank": 1,
            "evidence": ["sink matched by pattern only; no reachability evidence"]}


def _match_rule(rule: dict, file: str, sink_type: str, text: str, repo: str,
                has_evidence: bool) -> bool:
    if rule.get("sink_types") and sink_type not in rule["sink_types"]:
        return False
    globs = rule.get("path_globs")
    if globs and not any(fnmatch.fnmatch(file, g) for g in globs):
        return False
    hints = rule.get("repo_hints")
    if hints and not any(h in repo.lower() for h in hints):
        return False
    rx = rule.get("text_regex")
    if rx and not re.search(rx, text or ""):
        return False
    if rule.get("require_no_evidence") and has_evidence:
        return False
    return True


def apply_false_leads(file: str, sink_type: str, text: str = "", repo: str = "",
                      has_evidence: bool = False, rules: list | None = None) -> dict | None:
    """Return the first matching demotion rule (id/reason/demote) or None."""
    for rule in (rules if rules is not None else load_false_leads()):
        if _match_rule(rule, file, sink_type, text, repo, has_evidence):
            return {"id": rule["id"], "reason": rule["reason"], "demote": int(rule.get("demote", 30))}
    return None


def _corpus_index(corpus: dict) -> dict:
    """Index corpus entries that represent a public PoC / HackerOne report by file + sink."""
    files, sinks = set(), set()
    for e in corpus.get("git_security_commits", []):
        poc = e.get("has_public_poc") or e.get("hackerone") or e.get("poc_url") or \
              (e.get("source") in ("hackerone", "poc"))
        if not poc:
            continue
        for f in e.get("files", []) or []:
            files.add(os.path.basename(f))
        for s in e.get("sinks", []) or []:
            sinks.add(s)
    return {"files": files, "sinks": sinks}


def corpus_match_signal(file: str, sink_type: str, corpus_idx: dict) -> dict:
    """Boost if this finding's file or sink matches a known public PoC/H1 in the corpus."""
    base = os.path.basename(file)
    hit_file = base in corpus_idx.get("files", set())
    hit_sink = sink_type in corpus_idx.get("sinks", set())
    boost = (25 if hit_file else 0) + (10 if hit_sink else 0)
    return {"corpus_match": bool(boost), "boost": boost,
            "why": ("file in public-PoC corpus; " if hit_file else "") +
                   ("sink class seen in public-PoC corpus" if hit_sink else "")}


@dataclass(slots=True)
class TriagedFinding:
    file: str
    lineno: int
    sink_type: str
    cwe: str
    base_score: int
    final_score: int
    tier: str
    evidence: list = field(default_factory=list)
    demotion: dict | None = None
    corpus_signal: dict | None = None


def triage(findings: list, *, flow_sinks=None, frontier_files=None, corpus: dict | None = None,
           rules: list | None = None) -> list:
    """findings: list of dicts/objects with file/lineno/sink_type/cwe/(weight|score).
    Returns ranked TriagedFinding dicts (highest final_score first)."""
    rules = rules if rules is not None else load_false_leads()
    cidx = _corpus_index(corpus or {})
    out = []
    for f in findings:
        g = f if isinstance(f, dict) else {
            "file": getattr(f, "file", ""), "lineno": getattr(f, "lineno", 0),
            "sink_type": getattr(f, "sink_type", getattr(f, "sink", "")),
            "cwe": getattr(f, "cwe", ""),
            "weight": getattr(f, "weight", getattr(f, "score", 0))}
        file = g.get("file", ""); line = int(g.get("lineno") or 0)
        sink = g.get("sink_type") or g.get("sink") or ""
        base = int(g.get("weight") or g.get("score") or 0)
        text = g.get("text", "")
        repo = g.get("repo", "")
        ct = confidence_tier(file, line, flow_sinks=flow_sinks, frontier_files=frontier_files)
        has_ev = ct["tier"] != REGEX_ONLY
        final = base + _TIER_RANK[ct["tier"]] * 5
        cs = corpus_match_signal(file, sink, cidx)
        final += cs["boost"]
        dem = apply_false_leads(file, sink, text, repo, has_ev, rules)
        if dem:
            final = max(0, final - dem["demote"])
        out.append(TriagedFinding(file, line, sink, g.get("cwe", ""), base, final,
                                  ct["tier"], ct["evidence"], dem, cs if cs["corpus_match"] else None))
    out.sort(key=lambda t: (-t.final_score, -_TIER_RANK[t.tier]))
    from dataclasses import asdict
    return [asdict(t) for t in out]
