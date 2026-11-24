"""Tree-sitter loader + helpers shared by all language extractors.

Grammars are loaded lazily from the per-language pip wheels (tree_sitter_go/_c/_java/
_python). If tree-sitter or a grammar is missing, callers degrade gracefully.
"""
from __future__ import annotations
import functools

_GRAMMARS = {
    "go": "tree_sitter_go",
    "c": "tree_sitter_c",
    "java": "tree_sitter_java",
    "python": "tree_sitter_python",
}


@functools.lru_cache(maxsize=None)
def _parser(lang: str):
    try:
        from tree_sitter import Language, Parser
    except ModuleNotFoundError:
        return None
    mod_name = _GRAMMARS.get(lang)
    if not mod_name:
        return None
    try:
        mod = __import__(mod_name)
        language = Language(mod.language())
        return Parser(language)
    except Exception:
        return None


def available(lang: str) -> bool:
    return _parser(lang) is not None


def parse(lang: str, data: bytes):
    p = _parser(lang)
    if p is None:
        return None
    try:
        return p.parse(data)
    except Exception:
        return None


def text(node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", "ignore")


def walk(node):
    """Depth-first iteration over all descendants (inclusive)."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def children_by_type(node, type_name: str):
    return [c for c in node.children if c.type == type_name]


def first_by_type(node, type_name: str):
    for c in node.children:
        if c.type == type_name:
            return c
    return None
