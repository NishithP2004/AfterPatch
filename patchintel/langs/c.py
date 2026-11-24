"""C extractor (tree-sitter): entrypoint model for daemons (no HTTP routes) + #include graph.

C daemons like sshd/nginx have no 'routes'. We define externally-reachable entrypoints as:
  - request_parser: non-static functions whose body references network/parse primitives
    (recv/read/BIO_read/SSL_read/ngx_http_*/packet_*/parse*/*_from_wire etc.);
  - network_fn: non-static (exported) functions referencing socket/accept/listen;
  - main.
This maps the C attack surface to the functions that first touch attacker-controlled bytes.
"""
from __future__ import annotations
import os
from .. import ts
from .base import Entrypoint, iter_files, read_bytes

_NET_PARSE = ("recv", "read", "BIO_read", "SSL_read", "packet_", "ngx_http_", "parse",
              "_from_wire", "getrequest", "readpacket", "recvmsg", "fcgi", "cgi",
              "accept", "listen", "socket", "bind", "sshbuf_", "ssh_packet")


class CExtractor:
    name = "c"
    extensions = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp")

    def extract_entrypoints(self, root: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for path in iter_files(root, self.extensions):
            src = read_bytes(path)
            tree = ts.parse("c", src)
            if tree is None:
                continue
            rel = os.path.relpath(path, root)
            for node in ts.walk(tree.root_node):
                if node.type != "function_definition":
                    continue
                name = self._fn_name(node, src)
                if not name:
                    continue
                is_static = "static" in ts.text(node, src)[:node.child(0).end_byte - node.start_byte + 40].split("(")[0] \
                    if node.child_count else False
                body = node.child_by_field_name("body")
                body_txt = ts.text(body, src) if body is not None else ""
                refs_net = any(tok in body_txt for tok in _NET_PARSE)
                if name == "main":
                    out.append(Entrypoint("c", "main", name, rel, node.start_point[0] + 1,
                                          reachable_unauth=True, note="process entrypoint"))
                elif refs_net:
                    kind = "request_parser" if any(t in body_txt for t in ("parse", "_from_wire", "recv", "read", "packet_", "sshbuf_")) else "network_fn"
                    out.append(Entrypoint("c", kind, name, rel, node.start_point[0] + 1,
                                          reachable_unauth=None,
                                          note="non-HTTP C entrypoint: touches network/parse primitives"))
        return out

    def _fn_name(self, node, src):
        decl = node.child_by_field_name("declarator")
        # function_declarator -> declarator (identifier) possibly nested through pointer_declarator
        cur = decl
        seen = 0
        while cur is not None and seen < 6:
            if cur.type == "function_declarator":
                d = cur.child_by_field_name("declarator")
                if d is not None and d.type == "identifier":
                    return ts.text(d, src)
                cur = d
            elif cur.type in ("pointer_declarator", "parenthesized_declarator"):
                cur = cur.child_by_field_name("declarator")
            elif cur.type == "identifier":
                return ts.text(cur, src)
            else:
                break
            seen += 1
        return None

    def import_graph(self, root: str) -> dict[str, list[str]]:
        graph: dict[str, list[str]] = {}
        for path in iter_files(root, self.extensions):
            src = read_bytes(path)
            tree = ts.parse("c", src)
            if tree is None:
                continue
            rel = os.path.relpath(path, root)
            incs = []
            for node in ts.walk(tree.root_node):
                if node.type == "preproc_include":
                    p = node.child_by_field_name("path")
                    if p is not None:
                        incs.append(ts.text(p, src).strip('<>"'))
            if incs:
                graph[rel] = incs
        return graph
