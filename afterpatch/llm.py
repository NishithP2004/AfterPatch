"""Patch-semantics inference via a LOCAL LLM over Ollama (Tier 2, item 3).

A diff-level pass that asks a locally-run model to classify each candidate security commit:
  - is it a security fix?
  - which weakness class (CWE)?
  - what invariant does the fix enforce?
  - is the patch complete, or does it guard only one call path?
then drives the variant hunt by the INFERRED INVARIANT (find sibling call sites missing that
invariant) instead of brittle commit-subject regex.

Local-only: all prompts/outputs stay on the box via an Ollama server (default
http://localhost:11434). Model is CONFIGURABLE (default `gemma4:e2b`, per Nishith) via config or
`AFTERPATCH_LLM_MODEL` (legacy `PATCHINTEL_LLM_MODEL` still read as fallback); host via `AFTERPATCH_LLM_HOST` (legacy `PATCHINTEL_LLM_HOST` fallback). If the model is not pulled / the tag does
not exist, we DO NOT hard-fail: `available()` returns False and callers fall back to the existing
regex/heuristic path. Never sends code to any remote API.
"""
from __future__ import annotations
import json
import os
import re
from dataclasses import dataclass, field, asdict

DEFAULT_MODEL = "gemma4:e2b"
DEFAULT_HOST = "http://localhost:11434"


@dataclass(slots=True)
class LLMConfig:
    model: str = field(default_factory=lambda: os.environ.get("AFTERPATCH_LLM_MODEL") or os.environ.get("PATCHINTEL_LLM_MODEL") or DEFAULT_MODEL)
    host: str = field(default_factory=lambda: os.environ.get("AFTERPATCH_LLM_HOST") or os.environ.get("PATCHINTEL_LLM_HOST") or DEFAULT_HOST)
    enabled: bool = True
    timeout: int = 60


@dataclass(slots=True)
class PatchSemantics:
    is_security: bool
    cwe: str
    invariant: str
    complete: bool            # True if the fix looks complete; False = guards only one call path
    rationale: str
    source: str               # "llm" | "heuristic-fallback"

    def to_dict(self) -> dict:
        return asdict(self)


_PROMPT = """You are a security patch analyst. Analyze this git commit diff and answer ONLY with a \
single JSON object, no prose.

Commit subject: {subject}

Diff (unified):
{diff}

Return JSON with EXACTLY these keys:
  "is_security": boolean (true if this fixes a security vulnerability),
  "cwe": string (best-fit CWE id like "CWE-78", or "" if unknown/not security),
  "invariant": string (the safety invariant the fix ENFORCES, e.g. "command args must be a list, not a shell string"; "" if none),
  "complete": boolean (true if the fix covers all call paths; false if it guards only one path/call site),
  "rationale": string (one sentence).
JSON only:"""


class PatchClassifier:
    """Classifies a patch diff. `chat_fn` is injectable for tests (so unit tests never need a model)."""

    def __init__(self, cfg: LLMConfig | None = None, chat_fn=None):
        self.cfg = cfg or LLMConfig()
        self._chat_fn = chat_fn            # callable(prompt:str)->str, or None to use ollama
        self._client = None
        self._avail: bool | None = None

    # ---- availability (never raises) ----
    def available(self) -> bool:
        if self._chat_fn is not None:
            return True
        if not self.cfg.enabled:
            return False
        if self._avail is not None:
            return self._avail
        self._avail = self._probe()
        return self._avail

    def _probe(self) -> bool:
        try:
            import ollama
        except ModuleNotFoundError:
            return False
        try:
            self._client = ollama.Client(host=self.cfg.host)
            tags = self._client.list()
            names = {m.get("model") or m.get("name") for m in tags.get("models", [])}
            # accept exact tag, or the same base with any tag (helps when :latest vs :e2b)
            base = self.cfg.model.split(":")[0]
            ok = self.cfg.model in names or any((n or "").split(":")[0] == base for n in names)
            if not ok:
                import sys
                print(f"[llm] model '{self.cfg.model}' not found on {self.cfg.host} "
                      f"(have: {sorted(n for n in names if n)}); falling back to heuristics. "
                      f"Pull it with: ollama pull {self.cfg.model}", file=sys.stderr)
            return ok
        except Exception as e:
            import sys
            print(f"[llm] Ollama not reachable at {self.cfg.host} ({e}); using heuristic fallback.",
                  file=sys.stderr)
            return False

    def _chat(self, prompt: str) -> str:
        if self._chat_fn is not None:
            return self._chat_fn(prompt)
        import ollama
        if self._client is None:
            self._client = ollama.Client(host=self.cfg.host)
        resp = self._client.chat(model=self.cfg.model,
                                 messages=[{"role": "user", "content": prompt}],
                                 options={"temperature": 0})
        return resp.get("message", {}).get("content", "")

    # ---- classification ----
    def classify(self, subject: str, diff: str) -> PatchSemantics:
        if not self.available():
            return self._heuristic(subject, diff)
        prompt = _PROMPT.format(subject=subject[:300], diff=diff[:6000])
        try:
            raw = self._chat(prompt)
            data = _parse_json(raw)
            if data is None:
                return self._heuristic(subject, diff)
            return PatchSemantics(
                bool(data.get("is_security", False)),
                str(data.get("cwe", "") or ""),
                str(data.get("invariant", "") or ""),
                bool(data.get("complete", True)),
                str(data.get("rationale", "") or "")[:300],
                "llm")
        except Exception:
            return self._heuristic(subject, diff)

    # ---- heuristic fallback (the existing regex path, wrapped as a classifier) ----
    def _heuristic(self, subject: str, diff: str) -> PatchSemantics:
        from .corpus import SEC_MSG, _diff_sinks
        from .sinks import SINK_PATTERNS
        is_sec = bool(SEC_MSG.search(subject))
        sinks = _diff_sinks(diff) if diff else []
        cwe = ""
        if sinks:
            cwe = SINK_PATTERNS.get(sinks[0], ("", 0, ""))[2]
            is_sec = True
        return PatchSemantics(is_sec, cwe, "", True,
                              "heuristic: subject/diff regex (no LLM)", "heuristic-fallback")


def _parse_json(raw: str) -> dict | None:
    if not raw:
        return None
    # tolerate code fences / surrounding prose: grab the first {...} block
    m = re.search(r"\{.*\}", raw, re.DOTALL)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


# --------------------------------------------------------------- invariant-guided variants
def _invariant_tokens(invariant: str) -> list[str]:
    """Pull identifier-ish tokens from a natural-language invariant to search sibling code for."""
    toks = re.findall(r"[A-Za-z_][A-Za-z0-9_]{3,}", invariant or "")
    stop = {"must", "should", "that", "this", "with", "from", "into", "value", "values",
            "string", "shell", "list", "when", "only", "path", "call", "args", "true", "false",
            "input", "output", "allow", "check", "valid", "before", "after", "null", "none"}
    return [t for t in dict.fromkeys(toks) if t.lower() not in stop][:6]


def invariant_guided_variants(root: str, classified: list[dict], all_sink_hits: list) -> list[dict]:
    """Drive the variant hunt by the INFERRED INVARIANT: for each security commit with an
    invariant, find sibling call sites of the same sink that DON'T mention the invariant token(s).

    `classified`: corpus entries annotated with a `semantics` dict (is_security/invariant/sinks).
    """
    import os as _os
    out: list[dict] = []
    for entry in classified:
        sem = entry.get("semantics") or {}
        if not sem.get("is_security"):
            continue
        inv = sem.get("invariant") or ""
        toks = _invariant_tokens(inv)
        fixed = set(entry.get("files", []))
        for sink in entry.get("sinks", []):
            for h in all_sink_hits:
                if h.sink_type != sink or h.file in fixed:
                    continue
                # does the sibling file mention any invariant token? if not -> stronger lead
                mentions = False
                if toks:
                    try:
                        src = open(_os.path.join(root, h.file), encoding="utf-8", errors="ignore").read()
                        mentions = any(t in src for t in toks)
                    except OSError:
                        pass
                out.append({
                    "kind": "invariant_missing_variant",
                    "sink_type": sink,
                    "file": h.file,
                    "lineno": h.lineno,
                    "text": h.text,
                    "related_fix": entry.get("ident", ""),
                    "invariant": inv,
                    "invariant_tokens": toks,
                    "invariant_present": mentions,
                    "score": (SINK_W(sink)) + (0 if mentions else 40),
                    "rationale": (f"{sink} sibling of fix {entry.get('ident','')} "
                                  + ("MISSING the enforced invariant "
                                     f"({toks}) -> strong un-backported-variant lead."
                                     if not mentions else
                                     "already mentions the invariant tokens (likely patched).")),
                })
    out.sort(key=lambda d: -d["score"])
    # keep the strongest, dedup by location
    seen, uniq = set(), []
    for d in out:
        k = (d["file"], d["lineno"], d["sink_type"])
        if k not in seen:
            seen.add(k); uniq.append(d)
    return uniq[:200]


def SINK_W(sink: str) -> int:
    from .sinks import SINK_PATTERNS
    return SINK_PATTERNS.get(sink, ("", 0, ""))[1]


def classify_corpus(corpus: dict, root: str, classifier: "PatchClassifier | None" = None,
                    max_commits: int = 60) -> list[dict]:
    """Annotate corpus git-security commits with a `semantics` dict via the LLM (or heuristic
    fallback). Returns the annotated entries (also fetches each commit's diff for the model)."""
    import subprocess
    classifier = classifier or PatchClassifier()
    used_llm = classifier.available()
    out: list[dict] = []
    for entry in corpus.get("git_security_commits", [])[:max_commits]:
        sha = (entry.get("commits") or [entry.get("ident", "")])[0]
        diff = ""
        try:
            diff = subprocess.run(["git", "-C", root, "show", "--unified=3", "--pretty=format:%s",
                                   sha], capture_output=True, text=True, errors="replace",
                                  timeout=60).stdout
        except (subprocess.TimeoutExpired, OSError):
            pass
        sem = classifier.classify(entry.get("title", ""), diff)
        e = dict(entry)
        e["semantics"] = sem.to_dict()
        out.append(e)
    return out
