"""Java extractor (tree-sitter): Spring/JAX-RS routes, servlets, Coyote HTTP connector,
deserialization sinks + imports, with best-effort per-route auth detection."""
from __future__ import annotations
import os
from .. import ts
from .base import Entrypoint, iter_files, read_bytes
from .authhints import java_auth

_MAPPING_ANN = {"RequestMapping", "GetMapping", "PostMapping", "PutMapping",
                "DeleteMapping", "PatchMapping", "Path"}
_SERVLET_METHODS = {"doGet", "doPost", "doPut", "doDelete", "service"}
# Coyote / connector layer: the TRUE HTTP entry in servlet containers (Tomcat), where the
# raw request line/headers are parsed before any servlet/filter auth runs. Model these as
# request_parser entrypoints so container-level parser bugs are represented.
_PARSER_METHODS = {"parseRequestLine", "parseHeaders", "parseHeader", "service",
                   "prepareRequest", "postParseRequest", "fillHeaders", "parse"}
_PARSER_CLASS_HINTS = ("Http11Processor", "Http11InputBuffer", "CoyoteAdapter",
                       "AbstractHttp11Processor", "Http2UpgradeHandler", "AjpProcessor")


def _enclosing_class_anns(node, src) -> set[str]:
    """Collect annotation simple-names on the class enclosing `node`."""
    p = node.parent
    while p is not None and p.type != "class_declaration":
        p = p.parent
    if p is None:
        return set()
    anns: set[str] = set()
    # modifiers node precedes the class name; annotations live there
    for c in p.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type in ("annotation", "marker_annotation"):
                    an = m.child_by_field_name("name")
                    if an is not None:
                        anns.add(ts.text(an, src).split(".")[-1])
    return anns


def _enclosing_class_name(node, src) -> str:
    p = node.parent
    while p is not None and p.type != "class_declaration":
        p = p.parent
    if p is None:
        return ""
    n = p.child_by_field_name("name")
    return ts.text(n, src) if n is not None else ""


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
        # method-level annotations (bounded to this method's own modifiers)
        method_anns: set[str] = set()
        for c in node.children:
            if c.type == "modifiers":
                for m in c.children:
                    if m.type in ("annotation", "marker_annotation"):
                        an = m.child_by_field_name("name")
                        if an is not None:
                            method_anns.add(ts.text(an, src).split(".")[-1])
        class_anns = _enclosing_class_anns(node, src)
        auth = java_auth(method_anns, class_anns)

        mapping = [a for a in method_anns if a in _MAPPING_ANN]
        if mapping:
            path_str = ""
            for c in ts.walk(node):
                if c.type == "string_literal":
                    path_str = ts.text(c, src).strip('"'); break
                if c.start_point[0] > node.start_point[0]:
                    break
            note = f"@{mapping[0]}"
            if auth is False:
                note += " [auth-gated]"
            elif auth is True:
                note += " [permit-all]"
            return Entrypoint("java", "http_route", name, rel, node.start_point[0] + 1,
                              verb=mapping[0].replace("Mapping", "").upper() or "ANY",
                              path=path_str, reachable_unauth=auth, note=note)
        if name in _SERVLET_METHODS:
            cname = _enclosing_class_name(node, src)
            # Coyote/connector parser class? model as request_parser (pre-servlet entry)
            if any(h in cname for h in _PARSER_CLASS_HINTS):
                return Entrypoint("java", "request_parser", f"{cname}.{name}", rel,
                                  node.start_point[0] + 1, reachable_unauth=True,
                                  note="Coyote/connector HTTP request parser (pre-auth container entry)")
            note = "HttpServlet handler"
            if auth is False:
                note += " [auth-gated]"
            elif auth is True:
                note += " [permit-all]"
            return Entrypoint("java", "servlet", name, rel, node.start_point[0] + 1,
                              verb=name.replace("do", "").upper(), reachable_unauth=auth,
                              note=note)
        # Coyote request parser methods outside the servlet-name set
        if name in _PARSER_METHODS:
            cname = _enclosing_class_name(node, src)
            if any(h in cname for h in _PARSER_CLASS_HINTS):
                return Entrypoint("java", "request_parser", f"{cname}.{name}", rel,
                                  node.start_point[0] + 1, reachable_unauth=True,
                                  note="Coyote/connector HTTP request parser (pre-auth container entry)")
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
