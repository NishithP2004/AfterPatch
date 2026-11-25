"""Tier 2: first-class bug-class detectors."""
import os, textwrap
from afterpatch import bugclasses as B


def _w(tmp, rel, code):
    p = os.path.join(tmp, rel); os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    open(p, "w").write(textwrap.dedent(code)); return rel


def test_deser_multilang(tmp_path):
    _w(tmp_path, "a.py", "import pickle\ndef h(request):\n    pickle.loads(request.data)\n")
    _w(tmp_path, "b.rb", "def h(p)\n  Marshal.load(p)\nend\n")
    _w(tmp_path, "c.cs", "var f = new BinaryFormatter();\n")
    f = B.scan(str(tmp_path))
    classes = {x["detector"] for x in f if x["bug_class"] == "insecure_deserialization"}
    assert {"py_pickle", "ruby_marshal", "dotnet_binfmt"} <= classes


def test_zipslip_guard_demotion(tmp_path):
    _w(tmp_path, "unsafe.py", "import zipfile\ndef x(z):\n    z.extractall(dest)\n")
    _w(tmp_path, "safe.py", textwrap.dedent('''
        import os
        def x(z, dest):
            for m in z.namelist():
                p = os.path.realpath(os.path.join(dest, m))
                if not p.startswith(dest):
                    raise Exception("zip slip")
            z.extractall(dest)
    '''))
    f = {x["file"]: x for x in B.scan(str(tmp_path)) if x["bug_class"] == "path_traversal_zipslip"}
    assert f["unsafe.py"]["guard_present"] is False
    assert f["safe.py"]["guard_present"] is True
    assert f["unsafe.py"]["score"] > f["safe.py"]["score"]   # guarded one demoted


def test_ssrf_guard_and_request_taint(tmp_path):
    _w(tmp_path, "s.py", textwrap.dedent('''
        import requests
        def fetch(request):
            url = request.args.get("u")
            return requests.get(url, allow_redirects=True)
    '''))
    f = [x for x in B.scan(str(tmp_path)) if x["bug_class"] == "ssrf"]
    assert f and f[0]["request_tainted"] is True


def test_frontier_boosts_score(tmp_path):
    rel = _w(tmp_path, "api.py", "import pickle\ndef h(request):\n    pickle.loads(request.data)\n")
    lo = B.scan(str(tmp_path), frontier=set())
    hi = B.scan(str(tmp_path), frontier={os.path.normpath(rel)})
    assert hi[0]["score"] > lo[0]["score"]
    assert hi[0]["reachable_unauth"] == "pre-auth-reachable"
