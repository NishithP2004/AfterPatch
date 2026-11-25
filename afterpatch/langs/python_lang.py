"""Python language extractor adapter: reuses the high-fidelity AST authmap for entrypoints.

Python keeps its stdlib-AST route extractor + wrapper-aware auth boundary (superior to a
tree-sitter pass), surfaced through the common Entrypoint interface.
"""
from __future__ import annotations
from .base import Entrypoint
from ..authmap import map_routes


class PythonLangExtractor:
    name = "python"
    extensions = (".py",)

    def extract_entrypoints(self, root: str) -> list[Entrypoint]:
        verdicts, _ = map_routes(root)
        out = []
        for v in verdicts:
            out.append(Entrypoint("python", "http_route", v.handler, v.file, v.lineno,
                                  verb=v.verb, path=v.path, reachable_unauth=v.pre_auth,
                                  note=v.reason))
        return out

    def import_graph(self, root: str) -> dict[str, list[str]]:
        from ..deps import scan_imports
        return {"<repo>": sorted(scan_imports(root))}
