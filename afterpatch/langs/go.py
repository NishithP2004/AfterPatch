"""Go extractor (tree-sitter): HTTP routes/handlers + import graph, with best-effort
per-route auth detection and custom-router adapters.

Entrypoint model: HTTP route registrations (net/http, gorilla/mux, gin, echo, chi),
custom routers (Grafana RouteRegister .Get/.Post/..., gorilla-mux via a variable),
gRPC service registration (Register*Server), and functions with an
(http.ResponseWriter, *http.Request) signature. Kubernetes/containerd/Grafana-class
targets expose their attack surface as HTTP(S)/gRPC handlers -> these are the entrypoints.
"""
from __future__ import annotations
import os
import re
from .. import ts
from .base import Entrypoint, iter_files, read_bytes
from .authhints import go_auth
from ..authmodel import go_group_auth

# net/http, gorilla/mux, chi, gin, echo + Grafana RouteRegister (Title-case verbs)
_ROUTE_SELECTORS = {"HandleFunc", "Handle", "HandlerFunc", "Any",
                    "GET", "POST", "PUT", "DELETE", "PATCH",
                    "Get", "Post", "Put", "Delete", "Patch"}
_VERB_SELECTORS = {"GET", "POST", "PUT", "DELETE", "PATCH",
                   "Get", "Post", "Put", "Delete", "Patch"}
_GRPC_RE = re.compile(r"^Register\w+Server$")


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
            group_auth = go_group_auth(src.decode("utf-8", "ignore"))
            for node in ts.walk(tree.root_node):
                if node.type == "call_expression":
                    ep = self._route_call(node, src, rel, group_auth) or self._grpc_call(node, src, rel)
                    if ep:
                        out.append(ep)
                elif node.type == "function_declaration":
                    ep = self._handler_fn(node, src, rel)
                    if ep:
                        out.append(ep)
        return out

    def _route_call(self, node, src, rel, group_auth=None):
        func = node.child_by_field_name("function")
        if func is None or func.type != "selector_expression":
            return None
        field = func.child_by_field_name("field")
        if field is None:
            return None
        sel = ts.text(field, src)
        if sel not in _ROUTE_SELECTORS:
            return None
        operand = func.child_by_field_name("operand")
        receiver_text = ts.text(operand, src) if operand is not None else ""
        args = node.child_by_field_name("arguments")
        call_text = ts.text(node, src)
        path_str = ""
        verb = sel.upper() if sel in _VERB_SELECTORS else "ANY"
        if args is not None:
            for a in args.children:
                if a.type in ("interpreted_string_literal", "raw_string_literal"):
                    path_str = ts.text(a, src).strip('"`')
                    break
        # Precision: Title-case/verb selectors (.Get/.Post/.GET...) and HandleFunc/Handle
        # are overloaded (header.Get, values.Get, cache.Handle). Require a route-shaped
        # first-arg path literal starting with "/" to count as an HTTP route, which drops
        # the bulk of those false positives while keeping real router registrations.
        if sel in _VERB_SELECTORS or sel in ("HandleFunc", "Handle"):
            if not path_str.startswith("/"):
                return None
        auth = go_auth(call_text, receiver_text)
        # middleware-chain resolution: route registered on a gated group var (or its parent)?
        if auth is None and group_auth:
            recv_var = receiver_text.split(".")[0].strip()
            if recv_var in group_auth:
                auth = False
        note = "Go HTTP route registration"
        if "RouteRegister" in receiver_text or receiver_text in ("r", "route", "routes"):
            note = "Go route registration (custom/standard router)"
        if auth is False:
            note += " [auth-gated]"
        return Entrypoint("go", "http_route", sel, rel, node.start_point[0] + 1,
                          verb=verb, path=path_str, reachable_unauth=auth, note=note)

    def _grpc_call(self, node, src, rel):
        func = node.child_by_field_name("function")
        if func is None:
            return None
        if func.type == "selector_expression":
            field = func.child_by_field_name("field")
            fname = ts.text(field, src) if field is not None else ""
        elif func.type == "identifier":
            fname = ts.text(func, src)
        else:
            return None
        if not _GRPC_RE.match(fname):
            return None
        return Entrypoint("go", "grpc_service", fname, rel, node.start_point[0] + 1,
                          verb="RPC", reachable_unauth=None,
                          note="gRPC service registration (auth via interceptors; unverified)")

    def _handler_fn(self, node, src, rel):
        name_n = node.child_by_field_name("name")
        params = node.child_by_field_name("parameters")
        if name_n is None or params is None:
            return None
        ptext = ts.text(params, src)
        if "http.ResponseWriter" in ptext and "http.Request" in ptext:
            body = node.child_by_field_name("body")
            body_text = ts.text(body, src) if body is not None else ""
            auth = go_auth("", "", body_text)
            note = "func with (http.ResponseWriter, *http.Request) signature"
            if auth is False:
                note += " [in-handler auth check]"
            return Entrypoint("go", "http_handler", ts.text(name_n, src), rel,
                              node.start_point[0] + 1, reachable_unauth=auth, note=note)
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
