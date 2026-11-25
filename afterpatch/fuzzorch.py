"""Tier 2.5 - fuzzing orchestration.

Turns a ranked PRE-AUTH entrypoint into a runnable, coverage-guided harness without hand-writing
one each time:
  * `generate_harness()`  - templatize an Atheris harness stub from (module, callable, input_type).
  * `seed_corpus()`       - gather seeds from the project's own fixtures + an optional HackerOne
                            corpus dir, so the fuzzer starts from realistic inputs.
  * `grammar_dict()`      - emit a libFuzzer -dict of structural tokens for the input grammar
                            (HTTP / JSON / multipart / form), i.e. grammar-aware mutation.
  * `crash_signature()` / `CrashDB` - ASan-stack-hash crash dedup, each unique crash linked to the
                            sink + CWE it maps to, persisted to a JSON DB.

STATIC/LOCAL ONLY: this module generates harnesses and manages corpora/crash records on disk. It
never fuzzes a live system; harnesses do in-process parsing of attacker-shaped bytes only.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
from dataclasses import dataclass, asdict, field

# ---- input grammars: structural tokens for a libFuzzer -dict (grammar-aware mutation) ----------
_GRAMMAR_TOKENS = {
    "http": ['"GET "', '"POST "', '"PUT "', '"HTTP/1.1\\r\\n"', '"Host: "', '"Content-Length: "',
             '"Transfer-Encoding: chunked"', '"Content-Type: "', '"\\r\\n\\r\\n"', '"\\r\\n"'],
    "json": ['"{"', '"}"', '"["', '"]"', '":"', '","', '"\\""', '"null"', '"true"', '"false"',
             '"\\\\u0000"', '"1e309"', '"-0"'],
    "multipart": ['"--boundary"', '"Content-Disposition: form-data; name="', '"filename="',
                  '"\\r\\n\\r\\n"', '"--boundary--"'],
    "form": ['"="', '"&"', '"%00"', '"%0a"', '"+"', '"[]"'],
    "raw": [],
}

# per-input-type decode line inserted into the generated harness
_DECODE = {
    "json":      "        obj = fdp.ConsumeUnicodeNoSurrogates(atheris.ALL_REMAINING)\n"
                 "        payload = obj.encode('utf-8', 'surrogatepass')",
    "http":      "        payload = data",
    "multipart": "        payload = data",
    "form":      "        payload = data",
    "raw":       "        payload = data",
}

_TEMPLATE = '''#!/usr/bin/env python3
"""AUTO-GENERATED pre-auth fuzz harness (afterpatch fuzzorch).

Target entrypoint : {module}.{callable}
Input type        : {input_type}
Sink / CWE        : {sink} / {cwe}
Pre-auth reason   : {reason}

STATIC/LOCAL ONLY. In-process parsing of attacker-shaped bytes; no live system is touched.
Build/run: python3 {script_name} -runs=200000 corpus/ -dict={dict_name}
"""
import atheris
import sys

with atheris.instrument_imports():
    try:
        from {module} import {callable} as _target
    except Exception as _e:  # pragma: no cover - import-time env issue
        sys.stderr.write("could not import target: %r\\n" % (_e,))
        raise


def TestOneInput(data):
    fdp = atheris.FuzzedDataProvider(data)
{decode}
    try:
        _target(payload)
    except ({benign_excs}):
        # expected input-validation rejections - not bugs
        return


def main():
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
'''

_BENIGN = {
    "json": "ValueError, UnicodeDecodeError, TypeError",
    "http": "ValueError, TypeError",
    "multipart": "ValueError, TypeError",
    "form": "ValueError, TypeError",
    "raw": "ValueError, TypeError",
}


@dataclass(slots=True)
class HarnessSpec:
    module: str
    callable: str
    input_type: str = "raw"
    sink: str = ""
    cwe: str = ""
    reason: str = ""


def generate_harness(spec: HarnessSpec, out_dir: str) -> dict:
    """Write a runnable Atheris harness + a grammar -dict for `spec`. Returns the paths written."""
    it = spec.input_type if spec.input_type in _DECODE else "raw"
    os.makedirs(out_dir, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9]+", "_", f"{spec.module}_{spec.callable}").strip("_").lower()
    script_name = f"fuzz_{safe}.py"
    dict_name = f"{safe}.dict"
    src = _TEMPLATE.format(
        module=spec.module, callable=spec.callable, input_type=it,
        sink=spec.sink or "-", cwe=spec.cwe or "-", reason=spec.reason or "-",
        script_name=script_name, dict_name=dict_name,
        decode=_DECODE[it], benign_excs=_BENIGN[it],
    )
    script_path = os.path.join(out_dir, script_name)
    with open(script_path, "w") as f:
        f.write(src)
    os.chmod(script_path, 0o755)
    dict_path = grammar_dict(it, os.path.join(out_dir, dict_name))
    return {"script": script_path, "dict": dict_path, "input_type": it,
            "corpus": os.path.join(out_dir, "corpus")}


def grammar_dict(input_type: str, out_path: str) -> str:
    toks = _GRAMMAR_TOKENS.get(input_type, [])
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as f:
        f.write("# grammar-aware mutation dictionary (libFuzzer -dict)\n")
        for i, t in enumerate(toks):
            f.write(f"kw{i}={t}\n")
    return out_path


# ---------------------------------------------------------------- seed corpus harvesting --------
_FIXTURE_HINTS = ("fixtures", "testdata", "test_data", "corpus", "samples", "examples")
_EXT_BY_TYPE = {
    "json": (".json",), "http": (".http", ".raw", ".txt"), "multipart": (".multipart", ".txt"),
    "form": (".txt",), "raw": (".bin", ".dat", ".txt"),
}


def seed_corpus(repo: str, out_dir: str, input_type: str = "raw",
                hackerone_dir: str | None = None, max_files: int = 400,
                max_bytes: int = 64 * 1024) -> dict:
    """Copy realistic seed inputs into `out_dir` from the project's own fixtures (+ an optional
    HackerOne corpus dir). Returns a summary. Deterministic, no network."""
    os.makedirs(out_dir, exist_ok=True)
    exts = _EXT_BY_TYPE.get(input_type, _EXT_BY_TYPE["raw"])
    copied, sources = 0, []

    def _harvest(base: str, prefer_fixtures: bool) -> None:
        nonlocal copied
        if not base or not os.path.isdir(base):
            return
        for root, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules",)]
            rel_root = os.path.relpath(root, base).lower()
            in_fixture = any(h in rel_root for h in _FIXTURE_HINTS)
            if prefer_fixtures and not in_fixture:
                continue
            for name in files:
                if copied >= max_files:
                    return
                if not name.lower().endswith(exts):
                    continue
                src = os.path.join(root, name)
                try:
                    if os.path.getsize(src) > max_bytes:
                        continue
                    data = open(src, "rb").read()
                except OSError:
                    continue
                h = hashlib.sha1(data).hexdigest()[:16]
                with open(os.path.join(out_dir, h), "wb") as f:
                    f.write(data)
                copied += 1

    _harvest(repo, prefer_fixtures=True)
    if hackerone_dir:
        _harvest(hackerone_dir, prefer_fixtures=False)
        sources.append(hackerone_dir)
    return {"corpus_dir": out_dir, "seeds": copied, "input_type": input_type,
            "from_project_fixtures": True, "hackerone_dir": hackerone_dir}


# ---------------------------------------------------------------- ASan-stack-hash crash dedup ---
_ASAN_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s(]+)")
_LIBFUZZER_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+(?:in\s+)?([A-Za-z_][\w:.<>]*)")
_ERR = re.compile(r"(ERROR: AddressSanitizer:\s*\S+|==\d+==ERROR:[^\n]+|"
                  r"(?:SUMMARY: )?libFuzzer: (?:deadly signal|timeout|out-of-memory)|"
                  r"Uncaught Python exception:\s*\n?\s*\S+)")


def crash_signature(crash_text: str, frames: int = 5) -> dict:
    """Derive a stable signature from an ASan/libFuzzer/Atheris crash: (error-class, top-N frames)
    hashed. Two crashes with the same top stack collapse to one bug."""
    etype_m = _ERR.search(crash_text)
    etype = etype_m.group(0) if etype_m else "unknown"
    etype = re.sub(r"==\d+==", "", re.sub(r"\s+", " ", etype)).strip()
    top = []
    for line in crash_text.splitlines():
        m = _ASAN_FRAME.match(line) or _LIBFUZZER_FRAME.match(line)
        if m:
            fn = m.group(1)
            if fn.startswith("__") and "asan" in fn:
                continue
            top.append(fn)
        if len(top) >= frames:
            break
    sig = hashlib.sha256(("|".join([etype] + top)).encode()).hexdigest()[:16]
    return {"signature": sig, "error_class": etype, "top_frames": top}


@dataclass(slots=True)
class CrashRecord:
    signature: str
    error_class: str
    top_frames: list
    sink: str = ""
    cwe: str = ""
    count: int = 1
    example_path: str = ""


class CrashDB:
    """Dedup store: ASan-stack-hash -> crash record (linked to sink/CWE), persisted as JSON."""

    def __init__(self, path: str):
        self.path = path
        self.records: dict[str, CrashRecord] = {}
        if os.path.exists(path):
            try:
                raw = json.load(open(path))
                for sig, d in raw.get("records", {}).items():
                    self.records[sig] = CrashRecord(**d)
            except (OSError, ValueError, TypeError):
                pass

    def add(self, crash_text: str, sink: str = "", cwe: str = "",
            example_path: str = "") -> CrashRecord:
        s = crash_signature(crash_text)
        sig = s["signature"]
        if sig in self.records:
            self.records[sig].count += 1
            rec = self.records[sig]
            if sink and not rec.sink:
                rec.sink, rec.cwe = sink, cwe
            return rec
        rec = CrashRecord(sig, s["error_class"], s["top_frames"], sink, cwe, 1, example_path)
        self.records[sig] = rec
        return rec

    def save(self) -> str:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)) or ".", exist_ok=True)
        with open(self.path, "w") as f:
            json.dump({"records": {k: asdict(v) for k, v in self.records.items()}}, f, indent=2)
        return self.path

    def summary(self) -> dict:
        return {"unique_crashes": len(self.records),
                "total_observations": sum(r.count for r in self.records.values()),
                "records": [asdict(r) for r in self.records.values()]}


# ---------------------------------------------------------------- auto-orchestration ------------
_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
_FUNC_RE = re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(")


def _enclosing_func(path: str, lineno: int) -> str:
    try:
        lines = open(path, errors="replace").read().splitlines()
    except OSError:
        return ""
    for i in range(min(lineno, len(lines)) - 1, -1, -1):
        m = _DEF_RE.match(lines[i]) or _FUNC_RE.match(lines[i])
        if m:
            return m.group(1)
    return ""


def _module_path(repo: str, file_path: str) -> str:
    rel = os.path.relpath(file_path, repo)
    if rel.endswith(".py"):
        rel = rel[:-3]
    return rel.replace(os.sep, ".").lstrip(".")


_INPUT_BY_CWE = {"CWE-78": "json", "CWE-502": "json", "CWE-611": "json", "CWE-918": "json",
                 "CWE-22": "json", "CWE-94": "json"}


def orchestrate(repo: str, out_dir: str, sink_hits: list, top_n: int = 5,
                hackerone_dir: str | None = None) -> dict:
    """From ranked pre-auth sink hits, auto-generate a harness + seed corpus + grammar dict for the
    top-N. `sink_hits` are objects/dicts with .file/.lineno/.sink/.cwe/.score. Stubs may need the
    import line adjusted for the project's package layout (documented in each generated file)."""
    generated = []
    for h in sink_hits[:top_n]:
        g = h if isinstance(h, dict) else {
            "file": getattr(h, "file", ""), "lineno": getattr(h, "lineno", 0),
            "sink": getattr(h, "sink", None) or getattr(h, "sink_type", ""),
            "cwe": getattr(h, "cwe", ""),
        }
        fpath = os.path.join(repo, g["file"]) if not os.path.isabs(g["file"]) else g["file"]
        callable_name = _enclosing_func(fpath, int(g.get("lineno") or 0)) or "handler"
        itype = _INPUT_BY_CWE.get(g.get("cwe", ""), "json")
        spec = HarnessSpec(module=_module_path(repo, fpath), callable=callable_name,
                           input_type=itype, sink=g.get("sink", ""), cwe=g.get("cwe", ""),
                           reason=f"ranked pre-auth sink at {g.get('file')}:{g.get('lineno')}")
        sub = os.path.join(out_dir, re.sub(r"[^A-Za-z0-9]+", "_", spec.callable).lower() or "h")
        res = generate_harness(spec, sub)
        seed_corpus(repo, res["corpus"], itype, hackerone_dir=hackerone_dir, max_files=50)
        res.update({"module": spec.module, "callable": spec.callable, "sink": spec.sink,
                    "cwe": spec.cwe})
        generated.append(res)
    return {"out_dir": out_dir, "generated": generated, "count": len(generated)}
