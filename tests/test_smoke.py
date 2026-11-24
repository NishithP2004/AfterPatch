"""End-to-end smoke test: run the full pipeline against the already-cloned LiteLLM repo
and assert the generalized tool reproduces the earlier auth-boundary + candidate findings.

Requires /workspace/zeroday-cloud/litellm-scan/litellm to exist (the earlier clone).
Skips gracefully if absent. Uses the builtin taint engine (no network, no CodeQL build).
"""
import os
from patchintel import authmap, corpus as corpus_mod, sinks as sinks_mod, patchdiff, taint, report as report_mod

LITELLM = "/workspace/zeroday-cloud/litellm-scan/litellm"
PROXY = os.path.join(LITELLM, "litellm", "proxy")


def test_litellm_pipeline():
    if not os.path.isdir(PROXY):
        print("SKIP: litellm clone not found at", PROXY)
        return
    verdicts, meta = authmap.map_routes(PROXY)
    print("routes:", meta["total_routes"], "pre_auth:", meta["pre_auth_routes"])

    # 1) reproduces the auth-boundary result: wrappers resolved, sane pre-auth fraction.
    assert meta["autodetected_auth"] == ["user_api_key_auth"], meta["autodetected_auth"]
    for wrapper in ("archive_writer", "write_admin", "read_admin", "header_key_caller"):
        assert wrapper in meta["auth_enforcing_functions"], wrapper
    assert 30 <= meta["pre_auth_routes"] <= 300, meta["pre_auth_routes"]

    by = {(v.verb, v.path): v for v in verdicts}
    # These were AUTHED in the manual analysis (wrapper-gated) -> must be authed here.
    def find(path_sub, want_preauth):
        hits = [v for v in verdicts if path_sub in v.path]
        assert hits, f"route not found: {path_sub}"
        # at least one record must match the expected classification
        assert any(v.pre_auth == want_preauth for v in hits), \
            f"{path_sub}: expected pre_auth={want_preauth}, got {[v.pre_auth for v in hits]}"

    find("/skill-hub/skills/upload", False)
    find("roi-calculator/connections/test", False)
    find("/chat/completions", False)
    # These were PRE-AUTH in the manual analysis.
    find("/health/readiness", True)
    find("/public/model_hub", True)

    # 2) sink inventory + ranking runs and finds the known RCE-class sinks.
    hits = sinks_mod.inventory(LITELLM, "litellm")
    types = {h.sink_type for h in hits}
    assert "os_command" in types and "dynamic_import" in types, types
    pre_auth_files = {v.file for v in verdicts if v.pre_auth}
    ranked = sinks_mod.rank_by_proximity(hits, pre_auth_files)
    assert ranked and ranked[0]["score"] >= ranked[-1]["score"]

    # 3) corpus builds from git history (offline; no github).
    c = corpus_mod.build(LITELLM, max_commits=120, use_github=False)
    assert c["git_security_commits"], "no security commits mined"

    # 4) variant detector runs.
    variants = patchdiff.analyze(LITELLM, c, hits)
    assert isinstance(variants, list)

    # 5) taint (builtin) + report assembly.
    eng = taint.get_engine("builtin")
    tpaths = taint.paths_to_dict(eng.analyze(LITELLM, pre_auth_files, hits))
    cands = report_mod.build_candidates(ranked, tpaths, variants)
    assert cands, "no candidates produced"
    print("OK: pipeline reproduced auth-boundary + produced", len(cands), "candidates;",
          "security commits:", len(c["git_security_commits"]), "variants:", len(variants),
          "taint_paths:", len(tpaths))


if __name__ == "__main__":
    test_litellm_pipeline()
