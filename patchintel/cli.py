"""patch-intel CLI.

Subcommands:
  authmap   - map routes and compute the pre-auth reachable set
  corpus    - build the CVE/advisory -> fixing-commit -> sink corpus
  sinks     - dangerous-sink inventory ranked by pre-auth proximity
  variants  - incomplete-patch / regression / sibling-call-site findings
  scan      - run the full pipeline and emit report.md + report.json
"""
from __future__ import annotations
import argparse
import json
import os
import subprocess
import sys

from .config import AuthConfig
from . import authmap, corpus as corpus_mod, sinks as sinks_mod, patchdiff, taint as taint_mod, report as report_mod, deps as deps_mod, langscan as langscan_mod, sigsafety as sigsafety_mod, histsweep as histsweep_mod, intel as intel_mod, fuzz as fuzz_mod, harness as harness_mod, bindiff as bindiff_mod
from .langs import detect_languages
from . import authmodel as authmodel_mod
from . import bugclasses as bugclasses_mod
from . import llm as llm_mod
from . import fuzzorch as fuzzorch_mod
from . import orchestrator as orch_mod
from . import triage as triage_mod


def _ref(root: str) -> str:
    try:
        return subprocess.run(["git", "-C", root, "describe", "--tags", "--always"],
                              capture_output=True, text=True, timeout=30).stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return "?"


def _auth_cfg(args) -> AuthConfig:
    cfg = AuthConfig()
    if getattr(args, "auth_pattern", None):
        cfg.auth_patterns = list(args.auth_pattern)
    if getattr(args, "no_autodetect", False):
        cfg.autodetect = False
    return cfg


def cmd_authmap(args):
    verdicts, meta = authmap.map_routes(args.repo, _auth_cfg(args),
                                        extractor_names=args.framework or None)
    if args.json:
        print(report_mod.to_json({"meta": meta, "routes": authmap.verdicts_to_dict(verdicts)}))
        return
    print(f"routes={meta['total_routes']} pre_auth={meta['pre_auth_routes']} "
          f"auth_fns={len(meta['auth_enforcing_functions'])} autodetect={meta['autodetected_auth']}")
    for v in verdicts:
        if v.pre_auth or args.all:
            tag = "PRE-AUTH" if v.pre_auth else "authed  "
            print(f"[{tag}] {v.verb:7} {v.path}  <- {v.file}  deps={v.effective_deps}")


def cmd_corpus(args):
    c = corpus_mod.build(args.repo, max_commits=args.max_commits, use_github=not args.no_github)
    print(report_mod.to_json(c))


def cmd_sinks(args):
    verdicts, _ = authmap.map_routes(args.repo, _auth_cfg(args), extractor_names=args.framework or None)
    pre_auth_files = {v.file for v in verdicts if v.pre_auth}
    hits = sinks_mod.inventory(args.repo, args.subdir)
    ranked = sinks_mod.rank_by_proximity(hits, pre_auth_files)
    print(report_mod.to_json(ranked[: args.limit]))


def cmd_variants(args):
    c = corpus_mod.build(args.repo, max_commits=args.max_commits, use_github=not args.no_github)
    hits = sinks_mod.inventory(args.repo, args.subdir)
    findings = patchdiff.analyze(args.repo, c, hits)
    print(report_mod.to_json(findings))


def cmd_deps(args):
    r = deps_mod.analyze(args.repo, use_osv=not args.no_osv)
    print(report_mod.to_json(r))


def cmd_scan(args):
    root = args.repo
    os.makedirs(args.out, exist_ok=True)
    print("[1/6] auth-boundary map ...", file=sys.stderr)
    verdicts, authmeta = authmap.map_routes(root, _auth_cfg(args), extractor_names=args.framework or None)
    pre_auth = [d for d in authmap.verdicts_to_dict(verdicts) if d["pre_auth"]]
    pre_auth_files = {v.file for v in verdicts if v.pre_auth}

    print("[2/6] corpus (CVE->commit->sink) ...", file=sys.stderr)
    c = corpus_mod.build(root, max_commits=args.max_commits, use_github=not args.no_github)

    print("[3/6] multi-language entrypoints + sink inventory ...", file=sys.stderr)
    lang_counts = detect_languages(root)
    scan_langs = sorted(lang_counts)
    ls = langscan_mod.analyze(root, only=[l for l in scan_langs if l != "python"] or None)
    # reachability frontier = python pre-auth route files + other-language entrypoint files
    frontier = set(pre_auth_files) | set(ls.get("entrypoint_files", []))
    hits = sinks_mod.inventory(root, args.subdir, langs=scan_langs or ["python"])
    sink_ranked = sinks_mod.rank_by_proximity(hits, frontier)
    sig_findings = []
    if "c" in scan_langs and not args.no_sigsafety:
        print("[3b/6] signal-handler async-safety (C) ...", file=sys.stderr)
        sig_findings = sigsafety_mod.analyze(root)

    print("[4/6] incomplete-patch / variant detection ...", file=sys.stderr)
    variant_findings = patchdiff.analyze(root, c, hits)

    print("[5/6] taint / data-flow ...", file=sys.stderr)
    engine = taint_mod.get_engine(args.taint, allow_codeql=(args.taint in ("auto", "codeql") and args.enable_codeql))
    taint_paths = taint_mod.paths_to_dict(engine.analyze(root, pre_auth_files, hits))

    dep_result = None
    if not args.no_deps:
        print("[6/6] dependency / supply-chain analysis ...", file=sys.stderr)
        dep_result = deps_mod.analyze(root, use_osv=not args.no_osv)
        # cross-link known-vulnerable deps to the pre-auth reachability frontier
        vp = dep_result.get("vulnerable_packages") or []
        if vp:
            dep_result["vulnerable_packages_ranked"] = deps_mod.crosslink_reachability(
                root, vp, pre_auth_files)
            dep_result["vulnerable_preauth_reachable"] = sum(
                1 for x in dep_result["vulnerable_packages_ranked"] if x["reachable_preauth"])

    candidates = report_mod.build_candidates(sink_ranked, taint_paths, variant_findings, dep_result)
    target = {"repo": c.get("repo"), "root": root, "head": c.get("head"), "ref": _ref(root)}
    md = report_mod.render_markdown(target, authmeta, candidates, variant_findings,
                                    engine.name, pre_auth, dep_result, sig_findings)
    with open(os.path.join(args.out, "report.md"), "w") as fh:
        fh.write(md)
    with open(os.path.join(args.out, "report.json"), "w") as fh:
        fh.write(report_mod.to_json({
            "target": target, "auth_meta": authmeta,
            "pre_auth_routes": pre_auth, "candidates": candidates[: args.limit],
            "variant_findings": variant_findings, "taint_paths": taint_paths,
            "dependencies": dep_result,
            "languages": ls,
            "signal_safety": sig_findings[:50],
            "corpus": c,
        }))
    print(f"\nWrote {args.out}/report.md and {args.out}/report.json", file=sys.stderr)
    print(f"pre_auth_routes={authmeta['pre_auth_routes']} candidates={len(candidates)} "
          f"taint_engine={engine.name} taint_paths={len(taint_paths)}")


def cmd_langscan(args):
    r = langscan_mod.analyze(args.repo, only=args.lang or None)
    print(report_mod.to_json(r))


def cmd_authscore(args):
    """Tier 1 calibrated auth boundary: compiled gate map + scored entrypoints with evidence."""
    langs = sorted(detect_languages(args.repo))
    r = langscan_mod.analyze(args.repo, only=[l for l in langs if l != "python"] or None)
    out = {"auth_gate_map": r.get("auth_gate_map", []), "languages": {}}
    for lang, d in r.get("languages", {}).items():
        eps = d.get("entrypoints", [])
        if not args.all:
            eps = [e for e in eps if e.get("auth", {}).get("verdict") != "gated"]
        eps = sorted(eps, key=lambda e: -e.get("auth", {}).get("score", 0))[: args.limit]
        out["languages"][lang] = {
            "calibrated": d.get("auth_calibrated"), "legacy_tristate": d.get("auth"),
            "entrypoints": eps,
        }
    print(report_mod.to_json(out))


def cmd_bugscan(args):
    """Tier 2: first-class bug-class detectors (deser/SSRF/SSTI/zip-slip) + auth-bypass removals,
    ranked by pre-auth reachability with guard-aware demotion."""
    from . import histsweep as _hs
    frontier = _hs.reachability_frontier(args.repo)
    findings = bugclasses_mod.scan(args.repo, frontier)
    if not args.no_authbypass:
        findings += bugclasses_mod.auth_bypass_removals(args.repo)
    findings.sort(key=lambda f: -f.get("score", 0))
    if args.bug_class:
        findings = [f for f in findings if f["bug_class"] in args.bug_class]
    print(report_mod.to_json(findings[: args.limit]))


def cmd_patchsem(args):
    """Tier 2: local-LLM patch-semantics inference (is-security / CWE / invariant / complete),
    then invariant-guided variant hunt. Falls back to heuristics if no local model is present."""
    from .config import LLMConfig
    cfg = LLMConfig()
    if args.model:
        cfg.model = args.model
    if args.host:
        cfg.host = args.host
    classifier = llm_mod.PatchClassifier(llm_mod.LLMConfig(model=cfg.model, host=cfg.host))
    live = classifier.available()
    c = corpus_mod.build(args.repo, max_commits=args.max_commits, use_github=False)
    classified = llm_mod.classify_corpus(c, args.repo, classifier, max_commits=args.max_commits)
    out = {"llm_live": live, "model": cfg.model, "host": cfg.host,
           "classifier_source": "llm" if live else "heuristic-fallback",
           "classified": classified[: args.limit]}
    if args.variants:
        hits = sinks_mod.inventory(args.repo, langs=sorted(detect_languages(args.repo)) or ["python"])
        out["invariant_variants"] = llm_mod.invariant_guided_variants(args.repo, classified, hits)[: args.limit]
    print(report_mod.to_json(out))


def cmd_triage(args):
    """Tier 3.7: confidence tiers + known-false-lead auto-demotions + corpus-match signal."""
    langs = sorted(detect_languages(args.repo)) or ["python"]
    hits = sinks_mod.inventory(args.repo, langs=langs)
    findings = [{"file": h.file, "lineno": h.lineno, "sink_type": h.sink_type, "cwe": h.cwe,
                 "weight": h.weight, "text": h.text, "repo": args.repo} for h in hits]
    frontier = set()
    try:
        amap = authmap_mod.build(args.repo)
        frontier = {r.get("file", "") for r in amap.get("routes", []) if not r.get("auth", True)}
    except Exception:
        pass
    corpus = {}
    if args.with_corpus:
        try:
            corpus = corpus_mod.build(args.repo, max_commits=40, use_github=False)
        except Exception:
            corpus = {}
    ranked = triage_mod.triage(findings, frontier_files=frontier, corpus=corpus)
    print(report_mod.to_json({"count": len(ranked), "top": ranked[: args.limit]}))


def cmd_multiscan(args):
    """Tier 3.6: scan a queue of (repo[:ref]) targets into one deduped findings DB (keyed by
    normalized-context fingerprint; same pattern across repos collapses to one finding)."""
    targets = []
    for t in args.targets:
        if ":" in t and not os.path.isdir(t):
            repo, ref = t.rsplit(":", 1)
            targets.append((repo, ref))
        else:
            targets.append((t, None))
    print(report_mod.to_json(orch_mod.scan_many(targets, db_path=args.db)))


def cmd_monitor(args):
    """Tier 3.6: diff-over-time monitor - surface only NEW sinks / REMOVED guards between two refs."""
    print(report_mod.to_json(orch_mod.diff_over_time(args.repo, args.old_ref, args.new_ref)))


def cmd_fuzzorch(args):
    """Tier 2.5: auto-generate coverage-guided harnesses + seed corpora + grammar dicts for the
    top-N ranked pre-auth sinks, or dedup crash logs by ASan stack hash."""
    if args.dedup_dir:
        db = fuzzorch_mod.CrashDB(args.crash_db)
        for root, _d, files in os.walk(args.dedup_dir):
            for name in files:
                fp = os.path.join(root, name)
                try:
                    txt = open(fp, errors="replace").read()
                except OSError:
                    continue
                db.add(txt, example_path=fp)
        db.save()
        print(report_mod.to_json(db.summary()))
        return
    langs = sorted(detect_languages(args.repo)) or ["python"]
    hits = sinks_mod.inventory(args.repo, langs=langs)
    res = fuzzorch_mod.orchestrate(args.repo, args.out, hits, top_n=args.top,
                                   hackerone_dir=args.hackerone)
    print(report_mod.to_json(res))


def cmd_sigsafety(args):
    findings = sigsafety_mod.analyze(args.repo)
    print(report_mod.to_json(findings[: args.limit]))


def cmd_histsweep(args):
    r = histsweep_mod.sweep(args.repo, target=args.target,
                            max_commits=args.max_commits, use_github=not args.no_github)
    if args.limit:
        r["candidates"] = r["candidates"][: args.limit]
    print(report_mod.to_json(r))


def cmd_bindiff(args):
    r = bindiff_mod.run_pair(args.old, args.new, gh_home=args.ghidra_home, out_dir=args.out_dir)
    if args.limit and "deltas" in r:
        r["deltas"] = r["deltas"][: args.limit]
    print(report_mod.to_json(r))


def cmd_harness(args):
    v = harness_mod.LocalValidator(confirm_local_only=args.confirm_local_only)
    env = dict(kv.split("=", 1) for kv in (args.env or []))
    res = v.validate(args.image, args.container_port, args.route, verb=args.verb,
                     env=env or None, healthcheck_path=args.healthcheck)
    print(report_mod.to_json(res.to_dict()))


def cmd_fuzz(args):
    if args.list or not args.harness:
        print(report_mod.to_json({"atheris_available": fuzz_mod.available(),
                                  "harnesses": fuzz_mod.list_harnesses()}))
        return
    rc = fuzz_mod.run(args.harness, max_total_time=args.max_total_time,
                      runs=args.runs, extra=args.libfuzzer_arg)
    sys.exit(rc)


def cmd_intel(args):
    out = {}
    if args.cve:
        out["cves"] = intel_mod.enrich_cves(list(args.cve), use_network=not args.offline)
    if args.hexbrain_class:
        out["hexbrain"] = {wc: intel_mod.from_hexbrain(vuln_class=wc, limit=args.limit,
                                                       use_network=not args.offline)
                           for wc in args.hexbrain_class}
    print(report_mod.to_json(out))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patch-intel", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("repo", help="path to the target repo (cloned, at the pinned ref)")
        sp.add_argument("--framework", action="append", choices=["fastapi", "flask"],
                        help="force route extractor(s); default = auto-detect")
        sp.add_argument("--auth-pattern", action="append", help="extra/override auth name regex")
        sp.add_argument("--no-autodetect", action="store_true", help="disable auth dependency auto-detection")

    sp = sub.add_parser("authmap"); common(sp)
    sp.add_argument("--json", action="store_true"); sp.add_argument("--all", action="store_true")
    sp.set_defaults(func=cmd_authmap)

    sp = sub.add_parser("corpus"); common(sp)
    sp.add_argument("--max-commits", type=int, default=400); sp.add_argument("--no-github", action="store_true")
    sp.set_defaults(func=cmd_corpus)

    sp = sub.add_parser("sinks"); common(sp)
    sp.add_argument("--subdir", default=""); sp.add_argument("--limit", type=int, default=100)
    sp.set_defaults(func=cmd_sinks)

    sp = sub.add_parser("variants"); common(sp)
    sp.add_argument("--subdir", default=""); sp.add_argument("--max-commits", type=int, default=400)
    sp.add_argument("--no-github", action="store_true"); sp.set_defaults(func=cmd_variants)

    sp = sub.add_parser("sigsafety")
    sp.add_argument("repo", help="path to the target repo (C)")
    sp.add_argument("--limit", type=int, default=50)
    sp.set_defaults(func=cmd_sigsafety)

    sp = sub.add_parser("histsweep")
    sp.add_argument("repo", help="path to the target repo (cloned, full history)")
    sp.add_argument("--target", default=None, help="target label (default: repo dir name)")
    sp.add_argument("--max-commits", type=int, default=300)
    sp.add_argument("--no-github", action="store_true", help="skip GitHub advisory lookup (offline)")
    sp.add_argument("--limit", type=int, default=200)
    sp.set_defaults(func=cmd_histsweep)

    sp = sub.add_parser("bindiff")
    sp.add_argument("--old", required=True, help="unpatched binary (prior release)")
    sp.add_argument("--new", required=True, help="patched binary (release with the CVE fix)")
    sp.add_argument("--ghidra-home", default=None, help="Ghidra install dir (else $GHIDRA_HOME / autodetect)")
    sp.add_argument("--out-dir", default=None, help="where to write the per-binary hash exports")
    sp.add_argument("--limit", type=int, default=60)
    sp.set_defaults(func=cmd_bindiff)

    sp = sub.add_parser("harness")
    sp.add_argument("--image", required=True, help="official container image to pull+run locally")
    sp.add_argument("--container-port", type=int, required=True, help="HTTP port inside the container")
    sp.add_argument("--route", required=True, help="route path to benign-probe, e.g. /collective_rpc")
    sp.add_argument("--verb", default="GET", choices=["GET", "POST", "PUT", "PATCH", "DELETE"])
    sp.add_argument("--healthcheck", default="/", help="path to poll until the server is up")
    sp.add_argument("--env", action="append", help="K=V env var for the container (repeatable)")
    sp.add_argument("--confirm-local-only", action="store_true",
                    help="REQUIRED opt-in; without it the harness refuses (default-off, localhost-only)")
    sp.set_defaults(func=cmd_harness)

    sp = sub.add_parser("fuzz")
    sp.add_argument("harness", nargs="?", choices=sorted(fuzz_mod.HARNESSES),
                    help="which parser harness to fuzz; omit with --list to enumerate")
    sp.add_argument("--list", action="store_true", help="list harnesses and atheris availability")
    sp.add_argument("--max-total-time", type=int, default=60, help="seconds to fuzz (default 60)")
    sp.add_argument("--runs", type=int, default=None, help="fixed iteration count instead of a time budget")
    sp.add_argument("--libfuzzer-arg", action="append", help="pass-through libFuzzer flag (repeatable)")
    sp.set_defaults(func=cmd_fuzz)

    sp = sub.add_parser("intel")
    sp.add_argument("--cve", action="append", help="CVE id to score via EPSS + CISA-KEV (repeatable)")
    sp.add_argument("--hexbrain-class", action="append",
                    help="weakness class / sink_type to pull open HexBrain narratives for (repeatable)")
    sp.add_argument("--limit", type=int, default=6)
    sp.add_argument("--offline", action="store_true", help="no network; return stable empty/zero shape")
    sp.set_defaults(func=cmd_intel)

    sp = sub.add_parser("triage")
    sp.add_argument("repo", help="target repo")
    sp.add_argument("--with-corpus", action="store_true", help="add corpus-match (public PoC/H1) signal")
    sp.add_argument("--limit", type=int, default=40)
    sp.set_defaults(func=cmd_triage)

    sp = sub.add_parser("multiscan")
    sp.add_argument("targets", nargs="+", help="repos or repo:ref entries to scan into one DB")
    sp.add_argument("--db", default=None, help="findings DB JSON path (merges across runs)")
    sp.set_defaults(func=cmd_multiscan)

    sp = sub.add_parser("monitor")
    sp.add_argument("repo", help="git repo to diff over time")
    sp.add_argument("old_ref", help="previous ref (last scanned)")
    sp.add_argument("new_ref", nargs="?", default="HEAD", help="new ref (default HEAD)")
    sp.set_defaults(func=cmd_monitor)

    sp = sub.add_parser("fuzzorch")
    sp.add_argument("repo", nargs="?", default=".", help="target repo (for harness generation)")
    sp.add_argument("--out", default="fuzz-generated", help="output dir for generated harnesses")
    sp.add_argument("--top", type=int, default=5, help="generate for the top-N pre-auth sinks")
    sp.add_argument("--hackerone", default=None, help="optional HackerOne corpus dir to seed from")
    sp.add_argument("--dedup-dir", default=None, help="instead: dedup crash logs in this dir")
    sp.add_argument("--crash-db", default="crashes.json", help="crash-dedup DB path")
    sp.set_defaults(func=cmd_fuzzorch)

    sp = sub.add_parser("patchsem")
    sp.add_argument("repo", help="path to the target repo (with history)")
    sp.add_argument("--model", default=None, help="Ollama model (default gemma4:e2b / $PATCHINTEL_LLM_MODEL)")
    sp.add_argument("--host", default=None, help="Ollama host (default http://localhost:11434 / $PATCHINTEL_LLM_HOST)")
    sp.add_argument("--max-commits", type=int, default=40)
    sp.add_argument("--variants", action="store_true", help="also run the invariant-guided variant hunt")
    sp.add_argument("--limit", type=int, default=40)
    sp.set_defaults(func=cmd_patchsem)

    sp = sub.add_parser("bugscan")
    sp.add_argument("repo", help="path to the target repo")
    sp.add_argument("--bug-class", action="append",
                    choices=["insecure_deserialization", "ssrf", "ssti",
                             "path_traversal_zipslip", "auth_bypass"],
                    help="restrict to bug class(es)")
    sp.add_argument("--no-authbypass", action="store_true",
                    help="skip the git-history auth-guard-removal pass")
    sp.add_argument("--limit", type=int, default=100)
    sp.set_defaults(func=cmd_bugscan)

    sp = sub.add_parser("authscore")
    sp.add_argument("repo", help="path to the target repo")
    sp.add_argument("--all", action="store_true", help="include gated entrypoints too")
    sp.add_argument("--limit", type=int, default=100)
    sp.set_defaults(func=cmd_authscore)

    sp = sub.add_parser("langscan")
    sp.add_argument("repo", help="path to the target repo")
    sp.add_argument("--lang", action="append", choices=["python", "go", "c", "java"],
                    help="restrict to language(s); default = all detected")
    sp.set_defaults(func=cmd_langscan)

    sp = sub.add_parser("deps"); common(sp)
    sp.add_argument("--no-osv", action="store_true", help="skip OSV network lookup (offline)")
    sp.set_defaults(func=cmd_deps)

    sp = sub.add_parser("scan"); common(sp)
    sp.add_argument("--subdir", default="", help="restrict sink scan to a subdir (e.g. the server package)")
    sp.add_argument("--out", default="pintel-out")
    sp.add_argument("--max-commits", type=int, default=400)
    sp.add_argument("--no-github", action="store_true")
    sp.add_argument("--taint", default="auto", choices=["auto", "builtin", "codeql", "joern"])
    sp.add_argument("--enable-codeql", action="store_true",
                    help="allow the slow CodeQL DB build (minutes); off by default")
    sp.add_argument("--limit", type=int, default=200)
    sp.add_argument("--no-deps", action="store_true", help="skip dependency/supply-chain stage")
    sp.add_argument("--no-sigsafety", action="store_true", help="skip C signal-handler safety analysis")
    sp.add_argument("--no-osv", action="store_true", help="dependency stage: skip OSV network lookup")
    sp.set_defaults(func=cmd_scan)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
