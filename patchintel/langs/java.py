"""Java extractor (tree-sitter): Spring/JAX-RS routes, servlets, deserialization sinks + imports."""
from __future__ import annotations
import os
from .. import ts
from .base import Entrypoint, iter_files, read_bytes

_MAPPING_ANN = {"RequestMapping", "GetMapping", "PostMapping", "PutMapping",
                "DeleteMapping", "PatchMapping", "Path"}
_SERVLET_METHODS = {"doGet", "doPost", "doPut", "doDelete", "service"}


class JavaExtractor:
    name = "java"
    extensions = (".java",)

    def extract_entrypoints(self, root: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for path in iter_files(root, self.extensions):
            if path.endswith("Test.java") or "/test/" in path.replace(os.sep, "/"):
                continue
            src = read_bytes(path)
            tree = ts.parse("java", src)
            if tree is None:
                continue
            rel = os.path.relpath(path, root)
            for node in ts.walk(tree.root_node):
                if node.type == "method_declaration":
                    ep = self._method(node, src, rel)
                    if ep:
                        out.append(ep)
        return out

    def _method(self, node, src, rel):
        name_n = node.child_by_field_name("name")
        name = ts.text(name_n, src) if name_n else "?"
        # annotations
        anns = []
        for c in ts.walk(node):
            if c.type in ("annotation", "marker_annotation"):
                an = c.child_by_field_name("name")
                if an is not None:
                    anns.append(ts.text(an, src).split(".")[-1])
            if c.start_point[0] > node.start_point[0]:
                break
        mapping = [a for a in anns if a in _MAPPING_ANN]
        if mapping:
            path_str = ""
            for c in ts.walk(node):
                if c.type == "string_literal":
                    path_str = ts.text(c, src).strip('"'); break
                if c.start_point[0] > node.start_point[0]:
                    break
            return Entrypoint("java", "http_route", name, rel, node.start_point[0] + 1,
                              verb=mapping[0].replace("Mapping", "").upper() or "ANY",
                              path=path_str, reachable_unauth=None, note=f"@{mapping[0]}")
        if name in _SERVLET_METHODS:
            return Entrypoint("java", "servlet", name, rel, node.start_point[0] + 1,
                              verb=name.replace("do", "").upper(), reachable_unauth=None,
                              note="HttpServlet handler")
        return None

    def import_graph(self, root: str) -> dict[str, list[str]]:
        graph: dict[str, list[str]] = {}
        for path in iter_files(root, self.extensions):
            src = read_bytes(path)
            tree = ts.parse("java", src)
            if tree is None:
                continue
            rel = os.path.relpath(path, root)
            imps = []
            for node in ts.walk(tree.root_node):
                if node.type == "import_declaration":
                    txt = ts.text(node, src).replace("import", "").replace(";", "").strip()
                    imps.append(txt)
            if imps:
                graph[rel] = imps
        return graph
