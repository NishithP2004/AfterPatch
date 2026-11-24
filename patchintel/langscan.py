"""Multi-language entrypoint + sink analysis built on the tree-sitter extractors.

For Python, the authmap (wrapper-aware auth boundary) remains authoritative. For Go/C/Java,
we extract the language's closest 'externally-reachable entrypoint' and treat the files that
contain one as the reachability frontier used to rank sinks.
"""
from __future__ import annotations
from dataclasses import asdict

from .langs import detect_languages, get_extractor
from . import ts


def analyze(root: str, only: list[str] | None = None) -> dict:
    counts = detect_languages(root)
    langs = [l for l in counts if (only is None or l in only)]
    result = {
        "language_counts": counts,
        "grammars_available": {l: ts.available(l) for l in langs},
        "languages": {},
        "entrypoint_files": [],
    }
    ep_files: set[str] = set()
    for lang in langs:
        ex = get_extractor(lang)
        if ex is None or not ts.available(lang):
            continue
        # Python entrypoints come from authmap elsewhere; here we still expose them via adapter
        eps = ex.extract_entrypoints(root)
        ig = ex.import_graph(root)
        files = sorted({e.file for e in eps})
        ep_files.update(files)
        result["languages"][lang] = {
            "entrypoints": [asdict(e) for e in eps],
            "entrypoint_count": len(eps),
            "entrypoint_files": files,
            "import_graph_files": len(ig),
            "kinds": _kind_counts(eps),
        }
    result["entrypoint_files"] = sorted(ep_files)
    return result


def _kind_counts(eps) -> dict:
    out: dict[str, int] = {}
    for e in eps:
        out[e.kind] = out.get(e.kind, 0) + 1
    return out
