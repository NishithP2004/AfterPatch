"""Tier 2.3: local-LLM patch-semantics inference (mock classifier; no live model needed)."""
from patchintel.llm import PatchClassifier, LLMConfig, invariant_guided_variants, _parse_json, _invariant_tokens
from patchintel.sinks import SinkHit


def test_fallback_without_model():
    # no chat_fn + unreachable host -> available False, heuristic fallback (never raises)
    c = PatchClassifier(LLMConfig(model="nope:nope", host="http://127.0.0.1:9"))
    assert c.available() is False
    ps = c.classify("Fix RCE via pickle.loads of untrusted data (CVE-2020-0001)",
                    "- pickle.loads(x)\n+ json.loads(x)")
    assert ps.source == "heuristic-fallback" and ps.is_security and ps.cwe == "CWE-502"


def test_mock_llm_classify():
    def fake(prompt):
        return '{"is_security": true, "cwe": "CWE-78", "invariant": "use exec with arg list", "complete": false, "rationale": "x"}'
    c = PatchClassifier(chat_fn=fake)
    assert c.available() is True
    ps = c.classify("subj", "diff")
    assert ps.source == "llm" and ps.cwe == "CWE-78" and ps.complete is False


def test_json_parse_tolerates_fences():
    assert _parse_json('```json\n{"a":1}\n```') == {"a": 1}
    assert _parse_json("sure! {\"b\": true} done") == {"b": True}
    assert _parse_json("no json here") is None


def test_invariant_tokens():
    toks = _invariant_tokens("command args must be a list via shlex_quote not shell string")
    assert "shlex_quote" in toks and "shell" not in toks  # stopwords dropped


def test_invariant_guided_variants(tmp_path):
    import os
    (tmp_path / "safe.py").write_text("import os\ndef a(x):\n    shlex_quote(x)\n    os.system(x)\n")
    (tmp_path / "vuln.py").write_text("import os\ndef b(y):\n    os.system(y)\n")
    classified = [{
        "ident": "abc123", "files": ["other.py"], "sinks": ["os_command"],
        "semantics": {"is_security": True, "invariant": "sanitize with shlex_quote", "cwe": "CWE-78"},
    }]
    hits = [SinkHit("os_command", "CWE-78", 100, "safe.py", 4, "os.system(x)"),
            SinkHit("os_command", "CWE-78", 100, "vuln.py", 3, "os.system(y)")]
    v = invariant_guided_variants(str(tmp_path), classified, hits)
    by = {x["file"]: x for x in v}
    # vuln.py MISSING the invariant token outranks safe.py which has shlex_quote
    assert by["vuln.py"]["invariant_present"] is False
    assert by["safe.py"]["invariant_present"] is True
    assert by["vuln.py"]["score"] > by["safe.py"]["score"]
