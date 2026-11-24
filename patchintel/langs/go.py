"""Go extractor (tree-sitter): HTTP routes/handlers + import graph.

Entrypoint model: HTTP route registrations (net/http, gorilla/mux, gin, echo, chi) and
functions with an http.ResponseWriter/*http.Request signature. Kubernetes/containerd-class
targets expose their attack surface as HTTP(S)/gRPC handlers -> these are the entrypoints.
"""
from __future__ import annotations
import os
from .. import ts
from .base import Entrypoint, iter_files, read_bytes

EXue = (".go",)
_ROUTE_SELECTORS = {"HandleFunc", "Handle", "GET", "POST", "PUT", "DELETE", "PATCH",
                    "Any", "GefaultHandler", "HandlerFunc"}


class GoExtractor:
    name = "go"
    extensions = (".go",)

    def extract_entrypoints(self, root: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for path in iter_files(root, self.extensions):
            if path.endswith("_test.go"):
                continue
            src = read_bytes(path)
            tree = ts.parse("go", src)
            if tree is None:
                continue
            rel = os.path.relpath(path, root)
            for node in ts.walk(tree.root_node):
                if node.type == "call_expression":
                    ep = self._route_call(node, src, rel)
                    if ep:
                        out.append(ep)
                elif node.type == "function_declaration":
                    ep = self._handler_fn(node, src, rel)
                    if ep:
                        out.append(ep)
        return out

    def _route_call(self, node, src, rel):
        fn = ts.first_by_type(node, "selector_field")  # not used; use field 'function'
        func = node.child_by_field_name("function")
        if func is None or func.type != "selector_expression":
            return None
        field = func.child_by_field_name("field")
        if field is None:
            return None
        sel = ts.text(field, src)
        if sel not in _ROUTE_SELECTORS:
            return None
        args = node.child_by_field_name("arguments")
        path_str, verb = "", sel.upper() if sel in ("GET", "POST", "PUT", "DELETE", "PATCH") else "ANY"
        if args is not None:
            for a in args.children:
                if a.type in ("interpreted_string_literal", "raw_string_literal"):
                    path_str = ts.text(a, src).strip('"`')
                    break
        return Entrypoint("go", "http_route", sel, rel, node.start_point[0] + 1,
                          verb=verb, path=path_str, reachable_unauth=None,
                          note="Go HTTP route registration")

    def _handler_fn(self, node, src, rel):
        name_n = node.child_by_field_name("name")
        params = node.child_by_field_name("parameters")
        if name_n is None or params is None:
            return None
        ptext = ts.text(params, src)
        if "http.ResponseWriter" in ptext and "http.Request" in ptext:
            return Entrypoint("go", "http_handler", ts.text(name_n, src), rel,
                              node.start_point[0] + 1, reachable_unauth=None,
                              note="func with (http.ResponseWriter, *http.Request) signature")
        return None

    def import_graph(self, root: str) -> dict[str, list[str]]:
        graph: dict[str, list[str]] = {}
        for path in iter_files(root, self.extensions):
            src = read_bytes(path)
            tree = ts.parse("go", src)
            if tree is None:
                continue
            rel = os.path.relpath(path, root)
            imps: list[str] = []
            for node in ts.walk(tree.root_node):
                if node.type == "import_spec":
                    p = node.child_by_field_name("path")
                    if p is not None:
                        imps.append(ts.text(p, src).strip('"'))
            if imps:
                graph[rel] = imps
        return graph
