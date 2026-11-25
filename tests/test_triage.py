"""Tier 3.7: triage polish - confidence tiers, false-lead demotions, corpus-match signal."""
from patchintel.triage import (confidence_tier, apply_false_leads, corpus_match_signal,
                              _corpus_index, triage, load_false_leads,
                              PROVEN_FLOW, FRONTIER_ONLY, REGEX_ONLY)


def test_confidence_tiers():
    flow = {("app/x.py", 10)}
    frontier = {"app/y.py"}
    assert confidence_tier("app/x.py", 10, flow_sinks=flow)["tier"] == PROVEN_FLOW
    assert confidence_tier("app/y.py", 5, frontier_files=frontier)["tier"] == FRONTIER_ONLY
    r = confidence_tier("app/z.py", 1)
    assert r["tier"] == REGEX_ONLY and r["evidence"]


def test_false_lead_fluentbit():
    d = apply_false_leads("plugins/in_exec/in_exec.c", "os_command", repo="/t/fluent-bit")
    assert d and d["id"] == "fluentbit-in-exec-by-design" and d["demote"] > 0
    # same sink elsewhere is NOT demoted by that rule
    assert apply_false_leads("app/routes.py", "os_command", repo="/t/myapp") is None


def test_false_lead_csrc_kernel():
    d = apply_false_leads("csrc/attention/kernel.cu", "unsafe_free", repo="/t/vllm")
    assert d and d["id"] == "c-kernel-csrc-overflag"


def test_false_lead_guard_removal_needs_no_evidence():
    # generic token, no evidence -> demoted
    assert apply_false_leads("a.py", "auth_bypass_removal", text="verify_token()",
                             has_evidence=False) is not None
    # same but WITH evidence -> not demoted by this rule
    assert apply_false_leads("a.py", "auth_bypass_removal", text="verify_token()",
                             has_evidence=True) is None


def test_corpus_match_signal():
    corpus = {"git_security_commits": [
        {"files": ["src/parser.c"], "sinks": ["os_command"], "has_public_poc": True},
        {"files": ["other.c"], "sinks": ["noise"]},  # no poc flag -> ignored
    ]}
    idx = _corpus_index(corpus)
    assert corpus_match_signal("src/parser.c", "os_command", idx)["boost"] == 35
    assert corpus_match_signal("unrelated.py", "deser", idx)["boost"] == 0


def test_triage_ranks_and_demotes():
    findings = [
        {"file": "app/route.py", "lineno": 10, "sink_type": "os_command", "cwe": "CWE-78", "weight": 100},
        {"file": "plugins/in_exec/x.c", "lineno": 3, "sink_type": "os_command", "cwe": "CWE-78",
         "weight": 100, "repo": "/t/fluent-bit"},
    ]
    ranked = triage(findings, frontier_files={"app/route.py"})
    # the frontier finding outranks the demoted fluent-bit one
    assert ranked[0]["file"] == "app/route.py" and ranked[0]["tier"] == FRONTIER_ONLY
    assert ranked[1]["demotion"] is not None
    assert ranked[0]["final_score"] > ranked[1]["final_score"]


def test_rules_load():
    assert len(load_false_leads()) >= 4
