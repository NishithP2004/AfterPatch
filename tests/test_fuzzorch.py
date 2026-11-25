"""Tier 2.5: fuzzing orchestration - harness gen, seed corpus, grammar dict, ASan crash dedup."""
import os
from afterpatch.fuzzorch import (HarnessSpec, generate_harness, grammar_dict, seed_corpus,
                                 crash_signature, CrashDB, orchestrate)


def test_generate_harness(tmp_path):
    spec = HarnessSpec(module="app.routes", callable="create_item", input_type="json",
                       sink="os_command", cwe="CWE-78", reason="pre-auth")
    res = generate_harness(spec, str(tmp_path / "h"))
    src = open(res["script"]).read()
    assert "from app.routes import create_item as _target" in src
    assert "atheris.instrument_imports" in src and "FuzzedDataProvider" in src
    assert "os_command" in src and "CWE-78" in src
    # grammar dict carries JSON structural tokens
    d = open(res["dict"]).read()
    assert "kw0=" in d and '"{"' in d


def test_grammar_dict_types(tmp_path):
    http = open(grammar_dict("http", str(tmp_path / "a.dict"))).read()
    assert "GET " in http and "Transfer-Encoding: chunked" in http
    raw = open(grammar_dict("raw", str(tmp_path / "b.dict"))).read()
    assert raw.strip().splitlines()[0].startswith("#")  # header only, no tokens


def test_seed_corpus(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tests" / "fixtures").mkdir(parents=True)
    (repo / "tests" / "fixtures" / "a.json").write_text('{"x": 1}')
    (repo / "src").mkdir()
    (repo / "src" / "ignore.json").write_text('{"y": 2}')  # not in a fixtures dir
    out = tmp_path / "corpus"
    res = seed_corpus(str(repo), str(out), "json")
    assert res["seeds"] == 1  # only the fixtures one
    assert len(os.listdir(out)) == 1


def test_crash_signature_dedup():
    a = ("==123==ERROR: AddressSanitizer: heap-buffer-overflow\n"
         "    #0 0x1 in parse_json /src/j.c:10\n    #1 0x2 in validate /src/v.c:20\n")
    b = ("==999==ERROR: AddressSanitizer: heap-buffer-overflow\n"
         "    #0 0x9 in parse_json /src/j.c:10\n    #1 0x8 in validate /src/v.c:20\n")
    c = ("==5==ERROR: AddressSanitizer: stack-overflow\n    #0 0x1 in other /src/o.c:1\n")
    assert crash_signature(a)["signature"] == crash_signature(b)["signature"]  # same top stack
    assert crash_signature(a)["signature"] != crash_signature(c)["signature"]


def test_crashdb_links_cwe(tmp_path):
    db = CrashDB(str(tmp_path / "db.json"))
    txt = "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x1 in sink_fn /s.c:1\n"
    r1 = db.add(txt, sink="os_command", cwe="CWE-78")
    r2 = db.add(txt)  # duplicate -> count increments, keeps link
    assert r1.signature == r2.signature and r2.count == 2 and r2.cwe == "CWE-78"
    db.save()
    assert CrashDB(str(tmp_path / "db.json")).summary()["unique_crashes"] == 1


def test_orchestrate(tmp_path):
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        "import os\ndef create_item(body):\n    os.system(body['cmd'])\n")
    hits = [{"file": "app/routes.py", "lineno": 3, "sink": "os_command", "cwe": "CWE-78"}]
    res = orchestrate(str(repo), str(tmp_path / "gen"), hits, top_n=1)
    assert res["count"] == 1
    g = res["generated"][0]
    assert g["callable"] == "create_item" and g["module"] == "app.routes"
    assert os.path.exists(g["script"]) and os.path.isdir(g["corpus"])
