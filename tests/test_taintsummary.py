"""Tier 1.2: summary-based interprocedural taint."""
import os, textwrap
from patchintel.taintsummary import SummaryTaintEngine
from patchintel.sinks import SinkHit


def _write(tmp, rel, code):
    p = os.path.join(tmp, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(textwrap.dedent(code)); return rel


def test_interprocedural_flow(tmp_path):
    rel = _write(tmp_path, "app.py", '''
        import os
        def run_cmd(c):
            os.system(c)              # sink here, param c
        def helper(x):
            return x                  # param->return passthrough
        async def handler(request):
            body = await request.json()
            name = helper(body)       # taint flows through helper's return
            run_cmd(name)             # ...into run_cmd whose param reaches os.system
    ''')
    hits = [SinkHit("os_command", "CWE-78", 100, rel, 4, "os.system(c)")]
    paths = SummaryTaintEngine().analyze(str(tmp_path), {rel}, hits)
    assert paths, "should find the cross-function flow"
    # at least one path should be an interprocedural (cross-hop) medium-confidence flow
    assert any(p.confidence == "medium" for p in paths)


def test_no_flow_when_not_tainted(tmp_path):
    rel = _write(tmp_path, "safe.py", '''
        import os
        def handler(request):
            os.system("ls -la")       # constant, not request-derived
    ''')
    hits = [SinkHit("os_command", "CWE-78", 100, rel, 4, 'os.system("ls -la")')]
    paths = SummaryTaintEngine().analyze(str(tmp_path), {rel}, hits)
    assert paths == []


def test_summary_param_to_sink(tmp_path):
    rel = _write(tmp_path, "m.py", '''
        import os
        def sink_wrap(cmd):
            os.system(cmd)
    ''')
    hits = [SinkHit("os_command", "CWE-78", 100, rel, 4, "os.system(cmd)")]
    eng = SummaryTaintEngine()
    fns = eng._index(str(tmp_path), {rel: {4: "os_command"}})
    by = {f.name: f for f in fns}
    eng._compute_summaries(fns, lambda n: by.get(n), {rel: {4: "os_command"}})
    assert "cmd" in by["sink_wrap"].summary_sink


def test_codeql_preauth_seed_generator(tmp_path):
    from patchintel import taint
    out = tmp_path / "preauth-sources.yml"
    rows = [{"file": "pkg/api.py", "handler": "serve", "pre_auth": True},
            {"file": "pkg/admin.py", "handler": "adm", "pre_auth": False}]
    n = taint.write_preauth_sources(rows, str(out))
    txt = out.read_text()
    assert n == 1
    assert "preauthSourceRow" in txt and '["pkg/api.py", "serve"]' in txt
    assert "admin.py" not in txt            # gated route not seeded
    import os
    assert os.path.isfile(os.path.join(taint.preauth_pack_dir(), "PreauthCommandInjection.ql"))
