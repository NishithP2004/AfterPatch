"""EPSS/KEV prioritization + HexBrain corpus arm (offline, monkeypatched network)."""
import json
import pytest

from afterpatch import intel


def test_enrich_offline_is_safe():
    # use_network=False must never touch the network and must return a stable shape
    out = intel.enrich_cves(["CVE-2021-44228", "not-a-cve"], use_network=False)
    assert "CVE-2021-44228" in out
    assert out["CVE-2021-44228"]["priority"] == 0.0
    assert out["CVE-2021-44228"]["kev"] is False


def test_fusion_kev_overrides(monkeypatch):
    monkeypatch.setattr(intel, "fetch_epss",
                        lambda cves, **k: {"CVE-2024-6387": {"epss": 0.99, "percentile": 0.99},
                                           "CVE-2020-0001": {"epss": 0.10, "percentile": 0.50}})
    monkeypatch.setattr(intel, "fetch_kev", lambda **k: {"CVE-2020-0001"})
    out = intel.enrich_cves(["CVE-2024-6387", "CVE-2020-0001"])
    # high EPSS, not in KEV -> ~99
    assert 98 <= out["CVE-2024-6387"]["priority"] <= 100
    # low EPSS but in KEV -> floored to 85
    assert out["CVE-2020-0001"]["kev"] is True
    assert out["CVE-2020-0001"]["priority"] == 85.0


def test_sink_to_hbclass():
    assert intel._hb_class_for_sink("os_command") == "rce"
    assert intel._hb_class_for_sink("mem_unsafe") == "mem"
    assert intel._hb_class_for_sink("ssrf_http") == "ssrf"
    assert intel._hb_class_for_sink("nope") is None


def test_hexbrain_offline_safe():
    assert intel.from_hexbrain(vuln_class="os_command", use_network=False) == []


def test_hexbrain_parse(monkeypatch):
    # discovery page + one report, both mocked
    monkeypatch.setattr(intel, "discover_report_ids", lambda slug, **k: [12345])
    monkeypatch.setattr(intel, "fetch_report", lambda rid, **k: {
        "id": 12345, "title": "RCE via X", "url": "u", "program": "Acme",
        "weakness": "Code Execution", "vuln_class": "RCE", "severity": "critical",
        "bounty_usd": 5000, "cve_ids": ["CVE-2023-1"], "source": "s", "summary": "did a thing"})
    out = intel.from_hexbrain(vuln_class="os_command", limit=1)
    assert len(out) == 1
    e = out[0]
    assert e["source"] == "hexbrain" and e["ident"] == "12345"
    assert e["narrative"]["vuln_class"] == "RCE" and e["narrative"]["bounty_usd"] == 5000


def test_crosslink_folds_exploit_priority(tmp_path, monkeypatch):
    from afterpatch import deps
    # a target file that imports the vulnerable dist from a pre-auth file
    (tmp_path / "api.py").write_text("import requests\n")
    monkeypatch.setattr(intel, "fetch_epss", lambda cves, **k: {"CVE-2023-9": {"epss": 0.9, "percentile": 0.99}})
    monkeypatch.setattr(intel, "fetch_kev", lambda **k: {"CVE-2023-9"})
    vulns = [{"package": "requests==2.0.0", "detail": "bad", "ref": "GHSA-x", "cves": ["CVE-2023-9"]}]
    out = deps.crosslink_reachability(str(tmp_path), vulns, pre_auth_files={"api.py"})
    assert out[0]["reachable_preauth"] is True
    assert out[0]["kev"] is True
    assert out[0]["exploit_priority"] == 90.0  # epss 0.9 -> 90 exceeds KEV floor 85
