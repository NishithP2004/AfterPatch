"""Language registry: maps file extensions -> language, and language -> extractor.

Design: each language is a grammar (tree-sitter) + a thin extractor against the shared core.
The core (authmap for Python, sinks, patchdiff, deps, report) stays language-neutral; an
extractor emits Entrypoints (the language's closest 'externally-reachable entrypoint') and
an import/include graph.
"""
from __future__ import annotations
import os

EXT_TO_LANG = {
    ".py": "python",
    ".go": "go",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c",
    ".java": "java",
}


def detect_languages(root: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    skip = {".git", ".venv", "node_modules", "__pycache__", "dist", "build", ".tools", "vendor"}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            ext = os.path.splitext(f)[1].lower()
            lang = EXT_TO_LANG.get(ext)
            if lang:
                counts[lang] = counts.get(lang, 0) + 1
    return counts


def get_extractor(lang: str):
    if lang == "go":
        from .go import GoExtractor
        return GoExtractor()
    if lang == "c":
        from .c import CExtractor
        return CExtractor()
    if lang == "java":
        from .java import JavaExtractor
        return JavaExtractor()
    if lang == "python":
        from .python_lang import PythonLangExtractor
        return PythonLangExtractor()
    return None
