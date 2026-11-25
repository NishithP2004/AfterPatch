"""Commit-history variant sweep.

Runs the variant / incomplete-patch / regression detector across a target's FULL
security-fix history (git log over time), not a single release checkout. Surfaces four
candidate classes, ranked by (a) default pre-auth reachability and (b) closeness to a
confirmed prior unauth-RCE pattern:

  - silent_fix            : a security-shaped commit that changed a dangerous sink but
                            references NO CVE/GHSA id in its message (a fix that slipped in
                            quietly; the same bug may survive in an un-backported sibling).
  - incomplete_patch      : a sink type a past fix touched still matches at HEAD in a file
                            that fix changed (regression / incomplete) - via patchdiff.
  - unbackported_variant  : the same sink type a fix touched exists in sibling files the fix
                            never changed - via patchdiff.sibling_callsites.
  - reintroduced_invariant: a safety guard/invariant deleted by a later commit (the
                            regreSSHion class) - git pickaxe over guard tokens on deletions,
                            plus sigsafety handler->unsafe paths at HEAD for C daemons.

Honest discipline: everything is UNVERIFIED unless backtest-confirmed. Ranking is a triage
aid, not a verdict.
"""
from __future__ import annotations
import os
import re
import subprocess
from dataclasses import dataclass, asdict

from . import corpus as corpus_mod
from . import patchdiff
from .sinks import inventory, SINK_PATTERNS, LANG_SINK_PATTERNS
from .langs import detect_languages, get_extractor
from . import ts

CVE_ID = re.compile(r"(cve-\d{4}-\d+|ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.IGNORECASE)

# sink classes closest to a confirmed prior unauth RCE (PHP2shell/Node-brotli/regreSSHion/LiteLLM)
RCE_CLASS = {"os_command", "code_eval", "unsafe_deser", "mem_unsafe", "format_str",
             "ssti", "unsafe_ptr", "use_after_free"}

# guard/invariant tokens whose *deletion* historically reintroduced a bug
GUARD_TOKENS = [
    "DO_LOG_SAFE_IN_SIGHAND", "async-signal-safe", "signal-safe", "sanitize", "sanitise",
    "bounds check", "overflow check", "is_safe", "safe_in_sighand", "validate_", "verify_",
]

REACH_BONUS = 60     # candidate file holds a default pre-auth entrypoint
CLASS_BONUS = 40     # sink type is in the confirmed-RCE class

# Paths that are not the target's own attack surface (bundled deps, tests, examples, fuzz
# corpora, build artifacts). Dropped from both the frontier and the candidate set so the
# sweep stays focused on first-party, remotely-reachable code.
_NOISE = re.compile(
    r"(^|/)(tests?|testing|test_data|testdata|examples?|samples?|fuzz|benchmark[s]?|"
    r"third_party|3rdparty|vendor|deps|contrib|docs?)/|"
    r"(^|/)lib/(monkey|zstd|librdkafka|onigmo|chunkio|cmetrics|ctraces|cfl|msgpack|mbedtls|"
    r"jansson|jemalloc|luajit|miniz|snappy|lwrb|wasm|c-ares|flb_libco|sqlite|tutf8e|rbtree)"
    , re.IGNORECASE)


def _is_noise(path: str) -> bool:
    return bool(_NOISE.search(path.replace(os.sep, "/")))


@dataclass(slots=True)
class SweepCandidate:
    target: str
    klass: str                 # silent_fix | incomplete_patch | unbackported_variant | reintroduced_invariant
    sink_type: str
    file: str
    lineno: int
    text: str
    related: str               # commit / fix id
    score: int
    reachable_unauth: str      # "pre-auth-reachable" | "gated" | "unknown"
    rationale: str
    verified: str = "UNVERIFIED"


def _git(root: str, *a: str, timeout: int = 180) -> str:
    try:
        return subprocess.run(["git", "-C", root, *a], capture_output=True, text=True, errors="replace",
                              timeout=timeout).stdout
    except (subprocess.TimeoutExpired, OSError):
        return ""


def reachability_frontier(root: str) -> set[str]:
    """Relpaths of files that hold a *not-auth-gated* externally-reachable entrypoint.

    Python: pre-auth route files (authmap). Go/Java: langscan entrypoints with
    reachable_unauth != False. C: files with a network/parse entrypoint or signal handler.
    Best-effort; used only as a ranking bonus.
    """
    frontier: set[str] = set()
    counts = detect_languages(root)
    def _add(f):
        if f and not _is_noise(f):
            frontier.add(os.path.normpath(f))
    # Python via authmap
    if counts.get("python"):
        try:
            from . import authmap
            verdicts, _meta = authmap.map_routes(root)
            for v in verdicts:
                if getattr(v, "pre_auth", False):
                    _add(v.file)
        except Exception:
            pass
    for lang in ("go", "java", "c"):
        if not counts.get(lang) or not ts.available(lang):
            continue
        ex = get_extractor(lang)
        if ex is None:
            continue
        try:
            for e in ex.extract_entrypoints(root):
                if e.reachable_unauth is not False:   # unknown or open -> potential pre-auth
                    _add(e.file)
        except Exception:
            continue
    return frontier


def silent_fixes(target: str, corpus: dict, frontier: set[str]) -> list[SweepCandidate]:
    out: list[SweepCandidate] = []
    for e in corpus.get("git_security_commits", []):
        title = e.get("title", "")
        if CVE_ID.search(title):
            continue                     # references a CVE/GHSA -> not silent
        sinks = e.get("sinks", [])
        if not sinks:
            continue
        for sink in sinks:
            w = SINK_PATTERNS.get(sink, ("", 0, ""))[1]
            for f in e.get("files", [])[:6]:
                reach, rb = _reach(f, frontier)
                cb = CLASS_BONUS if sink in RCE_CLASS else 0
                out.append(SweepCandidate(
                    target, "silent_fix", sink, f, 0, title[:100], e.get("ident", ""),
                    w + rb + cb, reach,
                    f"security-shaped commit touched a {sink} sink but cites no CVE/GHSA "
                    f"- possible silent fix; check for un-backported siblings."))
    return out


def _reach(f: str, frontier: set[str]) -> tuple[str, int]:
    nf = os.path.normpath(f)
    if nf in frontier:
        return "pre-auth-reachable", REACH_BONUS
    return "unknown", 0


def reintroduced_invariants(root: str, target: str, frontier: set[str]) -> list[SweepCandidate]:
    out: list[SweepCandidate] = []
    # 1) git pickaxe: commits that DELETED a guard/invariant token
    for tok in GUARD_TOKENS:
        log = _git(root, "log", "--pickaxe-regex", "-S", re.escape(tok), "--oneline",
                   "-n", "8", "--", ".")
        for line in log.splitlines():
            if not line.strip():
                continue
            sha, _, subj = line.partition(" ")
            # confirm this commit removed (net) the token
            show = _git(root, "show", "--unified=0", "--pretty=format:", sha)
            dels = len(re.findall(r"^-.*" + re.escape(tok), show, re.MULTILINE))
            adds = len(re.findall(r"^\+.*" + re.escape(tok), show, re.MULTILINE))
            if dels > adds:
                files = re.findall(r"^\+\+\+ b/(.+)$", show, re.MULTILINE)
                f0 = files[0] if files else "-"
                reach, rb = _reach(f0, frontier)
                out.append(SweepCandidate(
                    target, "reintroduced_invariant", "guard_removed", f0, 0,
                    f"guard token '{tok}' removed", sha[:12], 50 + rb, reach,
                    f"commit {sha[:12]} net-removed safety token '{tok}' ('{subj[:50]}') "
                    f"- candidate reintroduction of a once-held invariant (regreSSHion class)."))
    # 2) C: live handler->unsafe paths at HEAD (long-lived unsafe sink in a signal context)
    if detect_languages(root).get("c") and ts.available("c"):
        try:
            from . import sigsafety
            for s in sigsafety.analyze(root):
                if s.get("remote_timed"):
                    f0 = s.get("file", "-")
                    reach, rb = _reach(f0, frontier)
                    out.append(SweepCandidate(
                        target, "reintroduced_invariant", "sig_unsafe", f0,
                        s.get("lineno", 0), f"{s.get('handler')} -> {s.get('unsafe_fn')}",
                        "-", 55 + rb, reach,
                        f"remote-timed signal handler '{s.get('handler')}' reaches async-signal-unsafe "
                        f"'{s.get('unsafe_fn')}' at HEAD - regreSSHion-class invariant check."))
        except Exception:
            pass
    return out


def sweep(root: str, target: str | None = None, max_commits: int = 300,
          use_github: bool = False) -> dict:
    target = target or os.path.basename(os.path.normpath(root))
    cor = corpus_mod.build(root, max_commits=max_commits, use_github=use_github)
    frontier = reachability_frontier(root)
    langs = list(detect_languages(root).keys())
    sink_hits = inventory(root, langs=[l for l in langs if l in LANG_SINK_PATTERNS or l == "python"])

    cands: list[SweepCandidate] = []
    cands += silent_fixes(target, cor, frontier)
    # incomplete / variant via patchdiff (operates on HEAD + corpus)
    for vf in patchdiff.analyze(root, cor, sink_hits):
        if vf["kind"] == "denylist_guard":
            continue   # history-independent; available via the `variants` command instead
        klass = {"sibling_callsite": "unbackported_variant",
                 "regression": "incomplete_patch",
                 "denylist_guard": "incomplete_patch"}.get(vf["kind"], vf["kind"])
        sink = vf["sink_type"]
        w = SINK_PATTERNS.get(sink, ("", 0, ""))[1]
        reach, rb = _reach(vf["file"], frontier)
        cb = CLASS_BONUS if sink in RCE_CLASS else 0
        cands.append(SweepCandidate(
            target, klass, sink, vf["file"], vf["lineno"], vf["text"][:120],
            vf["related_fix"], w + rb + cb, reach, vf["rationale"]))
    cands += reintroduced_invariants(root, target, frontier)

    cands = [c for c in cands if not _is_noise(c.file)]
    cands.sort(key=lambda c: -c.score)
    return {
        "target": target,
        "head": cor.get("head"),
        "security_commits": len(cor.get("git_security_commits", [])),
        "frontier_files": len(frontier),
        "candidate_count": len(cands),
        "by_class": _class_counts(cands),
        "candidates": [asdict(c) for c in cands],
    }


def _class_counts(cands) -> dict:
    out: dict[str, int] = {}
    for c in cands:
        out[c.klass] = out.get(c.klass, 0) + 1
    return out
