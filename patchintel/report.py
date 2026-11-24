"""Ranked report generator (markdown + JSON).

Combines all signals into a prioritized candidate list, optimized for the Zero Day Cloud
win condition: unauthenticated, remotely-reachable code-exec / SSRF.

Ranking score per sink candidate:
  base sink weight
  + 60  sink lives in a file that hosts a PRE-AUTH route   (reachability proxy)
  + 40  a taint path reaches it (builtin heuristic) ; +70 if CodeQL/Joern high-confidence
  + 30  it is a sibling/variant call-site of a known past fix
  + 15  plugin/callback/module-path load hint
"""
from __future__ import annotations
import json


def _top(seq, n):
    return seq[:n]


def build_candidates(sink_ranked: list[dict], taint_paths: list[dict],
                     variant_findings: list[dict], dep_result: dict | None = None) -> list[dict]:
    taint_by_loc = {}
    for t in taint_paths:
        taint_by_loc.setdefault((t["file"], t.get("sink_line")), []).append(t)
    variant_by_loc = {}
    for v in variant_findings:
        variant_by_loc.setdefault((v["file"], v.get("lineno")), []).append(v)

    cands = []
    for s in sink_ranked:
        loc = (s["file"], s["lineno"])
        score = s["score"]
        tpaths = taint_by_loc.get(loc, [])
        vfinds = variant_by_loc.get(loc, [])
        if tpaths:
            score += 70 if any(t["confidence"] == "high" for t in tpaths) else 40
        if vfinds:
            score += 30
        cands.append({
            **s,
            "score": score,
            "taint_paths": tpaths,
            "variant_of": [v["related_fix"] for v in vfinds if v["kind"] == "sibling_callsite"],
            "signals": _signals(s, tpaths, vfinds),
        })
    # Supply-chain fusion: a sink INSIDE vendored/bundled dependency code is directly
    # 'vulnerable code seeping in via a dependency' -> rank it with a supply-chain signal.
    for h in (dep_result or {}).get("vendored_sink_hits", []):
        cands.append({
            **h, "score": h.get("weight", 50) + 80, "in_preauth_file": False,
            "taint_paths": [], "variant_of": [],
            "signals": ["SUPPLY-CHAIN(vendored-dep)"] + (["PLUGIN-LOAD"] if h.get("plugin_hint") else []),
        })
    cands.sort(key=lambda c: c["score"], reverse=True)
    return cands


def _signals(s, tpaths, vfinds):
    sig = []
    if s["in_preauth_file"]:
        sig.append("PRE-AUTH-FILE")
    if tpaths:
        sig.append("TAINT-PATH(" + tpaths[0]["confidence"] + ")")
    if vfinds:
        sig.append("VARIANT-OF-FIX")
    if s.get("plugin_hint"):
        sig.append("PLUGIN-LOAD")
    return sig


def render_markdown(target: dict, authmeta: dict, candidates: list[dict],
                    variant_findings: list[dict], taint_engine: str,
                    pre_auth_sample: list[dict], dep_result: dict | None = None,
                    sig_findings: list[dict] | None = None) -> str:
    L = []
    L.append(f"# patch-intel report — {target.get('repo') or target.get('root')}")
    L.append("")
    L.append(f"- **HEAD:** `{target.get('head','?')}`  |  **pinned ref:** `{target.get('ref','?')}`")
    L.append(f"- **routes analyzed:** {authmeta['total_routes']}  |  **pre-auth routes:** "
             f"**{authmeta['pre_auth_routes']}**  |  auth-enforcing fns: {len(authmeta['auth_enforcing_functions'])}")
    L.append(f"- **auto-detected auth dependency:** {authmeta.get('autodetected_auth') or '—'}")
    L.append(f"- **taint engine:** `{taint_engine}`")
    L.append("")
    L.append("> Win condition targeted: **unauthenticated, remotely-reachable code-exec / SSRF.** "
             "Candidates in a pre-auth file with a taint path and a variant signal rank highest. "
             "All results are static; confirm reachability dynamically before any disclosure.")
    L.append("")
    L.append("## Top candidates")
    L.append("")
    L.append("| # | score | signals | sink | file:line | code |")
    L.append("|---|------|---------|------|-----------|------|")
    for i, c in enumerate(_top(candidates, 25), 1):
        code = c["text"].replace("|", "\\|")[:70]
        L.append(f"| {i} | {c['score']} | {' '.join(c['signals']) or '—'} | {c['sink_type']} "
                 f"({c['cwe']}) | `{c['file']}:{c['lineno']}` | `{code}` |")
    L.append("")
    L.append("## Pre-auth route surface (sample)")
    L.append("")
    for r in _top(pre_auth_sample, 40):
        L.append(f"- `{r['verb']} {r['path']}` — {r['file']}  _( {r['reason']} )_")
    L.append("")
    L.append("## Incomplete-patch / variant / regression findings (sample)")
    L.append("")
    for v in _top([v for v in variant_findings if v["kind"] == "denylist_guard"], 10):
        L.append(f"- **denylist guard** `{v['text']}` @ `{v['file']}:{v['lineno']}` — {v['rationale']}")
    for v in _top([v for v in variant_findings if v["kind"] == "regression"], 10):
        L.append(f"- **regression?** {v['sink_type']} @ `{v['file']}:{v['lineno']}` (fix {v['related_fix']}) — {v['rationale']}")
    L.append("")
    if sig_findings:
        L.append("## Signal-handler async-safety (C) — regreSSHion / CVE-2006-5051 class")
        L.append("")
        L.append("| # | score | signal | handler | unsafe call | remote-timed | path |")
        L.append("|---|------|--------|---------|-------------|--------------|------|")
        for i, f in enumerate(_top(sig_findings, 15), 1):
            L.append(f"| {i} | {f['score']} | {f['signal']} | `{f['handler']}` | "
                     f"`{f['unsafe_fn']}` | {'yes' if f['remote_timed'] else 'no'} | "
                     f"`{f['call_path'][:90]}` |")
        L.append("")
    if dep_result:
        L.append(render_deps_section(dep_result))
    L.append("## Dynamic-validation harness (design)")
    L.append(DYNAMIC_HARNESS_DESIGN)
    return "\n".join(L)


def render_deps_section(d: dict) -> str:
    L = ["## Dependency / supply-chain analysis", ""]
    L.append(f"- **lockfile:** `{d.get('lockfile_used') or '—'}`  |  declared direct: "
             f"{d.get('declared_direct')}  |  resolved: {d.get('resolved_total')} "
             f"(direct {d.get('resolved_direct')}, transitive {d.get('resolved_transitive')})")
    L.append(f"- **OSV status:** {d.get('osv_status')}  |  vulnerable package findings: "
             f"**{len(d.get('vulnerable_packages', []))}**")
    L.append(f"- **unused declared deps:** {len(d.get('unused_declared', []))}  |  "
             f"**phantom/undeclared imports:** {len(d.get('phantom_imports', []))}")
    L.append("")
    sus = d.get("suspicious", [])
    if sus:
        L.append("### Suspicious packages (supply-chain smells)")
        for s in sus[:25]:
            loc = f" `{s['file']}:{s['lineno']}`" if s.get("file") else ""
            L.append(f"- **{s['kind']}** [{s['severity']}] `{s['package']}`{loc} — {s['detail'][:140]}")
        L.append("")
    ranked = d.get("vulnerable_packages_ranked")
    vulns = d.get("vulnerable_packages", [])
    if ranked:
        pr = d.get("vulnerable_preauth_reachable", 0)
        L.append(f"### Vulnerable packages (OSV) — ranked by pre-auth reachability "
                 f"({pr} reach a pre-auth route file)")
        L.append("")
        L.append("| reach | severity | package | imported by | pre-auth importer | advisory |")
        L.append("|-------|----------|---------|-------------|-------------------|----------|")
        for v in ranked[:40]:
            tag = "PRE-AUTH" if v["reachable_preauth"] else ("imported" if v["importing_file_count"] else "—")
            paimp = (v["preauth_importers"][0] if v.get("preauth_importers") else "—")
            L.append(f"| {tag} | {v['severity']} | `{v['package']}` | {v['importing_file_count']} files "
                     f"| `{paimp}` | {v['ref']} |")
        L.append("")
    elif vulns:
        L.append("### Vulnerable packages (OSV)")
        L.append("")
        L.append("| severity | package | advisory | detail |")
        L.append("|----------|---------|----------|--------|")
        for v in vulns[:40]:
            L.append(f"| {v['severity']} | `{v['package']}` | {v['ref']} | {v['detail'][:80].replace('|','/')} |")
        L.append("")
    if d.get("phantom_imports"):
        L.append("### Phantom / undeclared imports (confusable-import review list)")
        L.append("`" + "`, `".join(d["phantom_imports"][:40]) + "`")
        L.append("")
    return "\n".join(L)


DYNAMIC_HARNESS_DESIGN = """
A thin harness to turn a ranked candidate into a confirmed finding, locally and safely:

1. **Spin up the target** from its official Docker/Compose (e.g. the Zero Day Cloud repo's
   per-target compose), pinned to the analyzed ref. Never touch a third-party/live host.
2. **Derive the request** from the candidate's pre-auth route: method + path, and a body that
   places an attacker-controlled value into the parameter the taint path flagged
   (for SSRF, point it at a local collaborator `http://127.0.0.1:<port>/<nonce>`; for code-exec,
   a benign marker like writing a unique file / sleeping N seconds).
3. **Send unauthenticated** (no key header) and assert the oracle:
   - SSRF: the local collaborator logs the nonce.
   - code-exec: the marker side effect occurs (file/sleep/DNS).
4. **Record** request, response, and oracle hit as machine-readable proof; never auto-escalate.
5. Gate everything behind `--confirm-local-only` and a fixed localhost allowlist.

Implemented as a stub interface (`patchintel/harness.py`); wire per-target request templates.
""".strip()


def to_json(obj) -> str:
    return json.dumps(obj, indent=2, default=str)
