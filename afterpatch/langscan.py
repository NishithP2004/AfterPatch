"""Multi-language entrypoint + sink analysis built on the tree-sitter extractors.

For Python, the authmap (wrapper-aware auth boundary) remains authoritative. For Go/C/Java,
we extract the language's closest 'externally-reachable entrypoint' and treat the files that
contain one as the reachability frontier used to rank sinks.
"""
from __future__ import annotations
from dataclasses import asdict

from .langs import detect_languages, get_extractor
from . import ts
from . import authmodel


def analyze(root: str, only: list[str] | None = None) -> dict:
    counts = detect_languages(root)
    langs = [l for l in counts if (only is None or l in only)]
    result = {
        "language_counts": counts,
        "grammars_available": {l: ts.available(l) for l in langs},
        "languages": {},
        "entrypoint_files": [],
    }
    gates = authmodel.compile_gates(root, langs)
    result["auth_gate_map"] = [g.__dict__ if hasattr(g, "__dict__") else g for g in _gates_dicts(gates)]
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
        ep_dicts = []
        for e in eps:
            d = asdict(e)
            v = authmodel.score(e.path, gates, frontier_hit=True, legacy=e.reachable_unauth)
            d["auth"] = v.to_dict()
            ep_dicts.append(d)
        result["languages"][lang] = {
            "entrypoints": ep_dicts,
            "entrypoint_count": len(eps),
            "entrypoint_files": files,
            "import_graph_files": len(ig),
            "kinds": _kind_counts(eps),
            "auth": _auth_counts(eps),
            "auth_calibrated": _calibrated_counts(ep_dicts),
        }
    result["entrypoint_files"] = sorted(ep_files)
    return result


def _gates_dicts(gates):
    from dataclasses import asdict as _ad
    return [_ad(g) for g in gates]


def _calibrated_counts(ep_dicts) -> dict:
    out = {"pre-auth": 0, "gated": 0, "unknown": 0}
    for d in ep_dicts:
        out[d["auth"]["verdict"]] = out.get(d["auth"]["verdict"], 0) + 1
    return out


def _kind_counts(eps) -> dict:
    out: dict[str, int] = {}
    for e in eps:
        out[e.kind] = out.get(e.kind, 0) + 1
    return out


def _auth_counts(eps) -> dict:
    """Best-effort per-route auth breakdown.

    unknown  -> no auth signal (ranked by proximity; treat 'pre-auth' as UNVERIFIED)
    gated    -> an auth gate was detected (NOT pre-auth)
    open     -> explicit permit-all / container pre-auth entry (genuinely pre-auth)
    """
    out = {"unknown": 0, "gated": 0, "open": 0}
    for e in eps:
        if e.reachable_unauth is False:
            out["gated"] += 1
        elif e.reachable_unauth is True:
            out["open"] += 1
        else:
            out["unknown"] += 1
    return out
