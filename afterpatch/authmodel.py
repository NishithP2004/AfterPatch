"""Calibrated auth-boundary resolver WITH evidence (Tier 1, item 1).

Turns the per-route tri-state guess into a 0-100 confidence score that a human can trust,
emitting WHY (which gate matched, by what mechanism). Adds per-framework middleware /
filter-chain resolvers that compile auth gates into a path-glob -> auth map:

  - Java: Spring Security config bean - .authorizeHttpRequests()/.authorizeRequests() with
    .requestMatchers(...)/.antMatchers(...) -> .permitAll()/.authenticated()/.hasRole()/
    .denyAll()/.anyRequest(...); plus web.xml <security-constraint>.
  - Go: middleware applied at Group(...)/.Use(...), resolved UP the router receiver chain
    (a child group inherits its parent's gate), plus auth-check calls inside the handler body.
  - Python: app.add_middleware(<AuthMiddleware>) global stack + router-level dependencies=[...].

Design: conservative and evidence-first.
  verdict "pre-auth"  - an explicit permit-all / open marker matched         (high confidence)
  verdict "gated"     - an auth gate matched (annotation/middleware/filter)   (high confidence)
  verdict "unknown"   - no signal either way                                  (low confidence)

Scores are CALIBRATED, not probabilities: an explicit permitAll is 90, a class/anyRequest
default is 70, a name-keyword middleware is 75, a frontier-only guess is 30. The old tri-state
(authhints) stays available for comparison via `legacy_verdict`.
"""
from __future__ import annotations
import os
import re
from dataclasses import dataclass, field, asdict

from .langs.base import iter_files, read_bytes


# --------------------------------------------------------------------------- types
@dataclass(slots=True)
class AuthVerdict:
    verdict: str            # "pre-auth" | "gated" | "unknown"
    score: int              # 0-100 confidence the verdict is correct
    method: str             # mechanism that decided it
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(slots=True)
class Gate:
    glob: str               # path glob the gate applies to (Spring/web.xml style, '/**' wildcards)
    verdict: str            # "pre-auth" | "gated"
    method: str
    evidence: str
    specificity: int = 0    # longer / less-wildcard globs win on conflict


# --------------------------------------------------------------------------- glob match
def _glob_to_re(glob: str) -> re.Pattern[str]:
    # Spring Ant-style: ** matches across segments, * within a segment.
    g = glob.strip()
    out = ["^"]
    i = 0
    while i < len(g):
        if g[i:i+2] == "**":
            out.append(".*")
            i += 2
        elif g[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(g[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _specificity(glob: str) -> int:
    # fewer wildcards + longer literal prefix = more specific
    return len(glob) - 10 * glob.count("*")


def match_gate(path: str, gates: list[Gate]) -> Gate | None:
    """Most-specific matching gate wins (Spring evaluates in order; we approximate by
    specificity so ordering bugs in extraction don't flip a verdict)."""
    best: Gate | None = None
    for gate in gates:
        if _glob_to_re(gate.glob).match(path):
            if best is None or gate.specificity > best.specificity:
                best = gate
    return best


# --------------------------------------------------------------------------- Java
# A fluent Spring-Security chain, e.g.
#   .requestMatchers("/public/**","/health").permitAll()
#   .antMatchers(HttpMethod.GET,"/api/**").authenticated()
#   .anyRequest().authenticated()
_MATCHER_RE = re.compile(
    r"\.(?:requestMatchers|antMatchers|mvcMatchers|regexMatchers)\s*\(([^)]*)\)\s*"
    r"\.(permitAll|authenticated|denyAll|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|fullyAuthenticated|rememberMe)\b",
    re.MULTILINE,
)
_ANYREQ_RE = re.compile(r"\.anyRequest\s*\(\s*\)\s*\.(permitAll|authenticated|denyAll|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|fullyAuthenticated)\b")
_STR_RE = re.compile(r'"([^"]*)"')
_OPEN_RULE = {"permitAll"}
_GATE_RULE = {"authenticated", "denyAll", "hasRole", "hasAnyRole", "hasAuthority",
              "hasAnyAuthority", "fullyAuthenticated", "rememberMe"}


def _verdict_for_rule(rule: str) -> str:
    return "pre-auth" if rule in _OPEN_RULE else "gated"


def java_security_gates(root: str) -> list[Gate]:
    """Parse Spring SecurityConfig fluent chains + web.xml into a path-glob -> auth map."""
    gates: list[Gate] = []
    for path in iter_files(root, (".java",)):
        low = path.replace(os.sep, "/")
        if "/test/" in low or low.endswith("Test.java"):
            continue
        src = read_bytes(path).decode("utf-8", "ignore")
        if "authorizeHttpRequests" not in src and "authorizeRequests" not in src and "SecurityFilterChain" not in src:
            continue
        rel = os.path.relpath(path, root)
        for m in _MATCHER_RE.finditer(src):
            arglist, rule = m.group(1), m.group(2)
            paths = _STR_RE.findall(arglist)
            verdict = _verdict_for_rule(rule)
            for p in paths or []:
                gates.append(Gate(p, verdict, f"spring-security:{rule}",
                                  f"{rel}: requestMatchers({p!r}).{rule}()", _specificity(p)))
        for m in _ANYREQ_RE.finditer(src):
            rule = m.group(1)
            gates.append(Gate("/**", _verdict_for_rule(rule), f"spring-security:anyRequest.{rule}",
                              f"{rel}: anyRequest().{rule}() (default)", -100))
    gates += _webxml_gates(root)
    return gates


_WEBXML_CONSTRAINT = re.compile(r"<security-constraint>(.*?)</security-constraint>", re.DOTALL | re.IGNORECASE)
_WEBXML_URL = re.compile(r"<url-pattern>\s*(.*?)\s*</url-pattern>", re.DOTALL | re.IGNORECASE)
_WEBXML_AUTHC = re.compile(r"<auth-constraint>(.*?)</auth-constraint>", re.DOTALL | re.IGNORECASE)
_WEBXML_ROLE = re.compile(r"<role-name>\s*(.*?)\s*</role-name>", re.DOTALL | re.IGNORECASE)


def _webxml_gates(root: str) -> list[Gate]:
    gates: list[Gate] = []
    for path in iter_files(root, (".xml",)):
        if os.path.basename(path) != "web.xml":
            continue
        src = read_bytes(path).decode("utf-8", "ignore")
        rel = os.path.relpath(path, root)
        for cons in _WEBXML_CONSTRAINT.findall(src):
            urls = _WEBXML_URL.findall(cons)
            authc = _WEBXML_AUTHC.search(cons)
            if authc is None:
                continue  # no <auth-constraint> => not an auth gate
            roles = _WEBXML_ROLE.findall(authc.group(1))
            # empty <auth-constraint/> = deny all; with roles = gated
            verdict = "gated"
            method = "web.xml:auth-constraint" + ("(deny-all)" if not roles else f"(roles={','.join(roles)})")
            for u in urls:
                glob = u.replace("/*", "/**")
                gates.append(Gate(glob, verdict, method, f"{rel}: <security-constraint> {u}", _specificity(glob)))
    return gates


# --------------------------------------------------------------------------- Go
# Middleware applied to a router/group and the group's base path, resolved up the chain.
_AUTH_KEYWORD = re.compile(
    r"(?i)(authenticat|authoriz|require[_]?auth|check[_]?auth|verify[_]?(token|jwt|auth|session)|"
    r"jwt[_]?(auth|middleware|verify)|login[_]?required|require[_]?login|bearer|"
    r"auth[_]?(middleware|required|handler|filter|guard|interceptor)|reqsignedin|reqgrafanaadmin|"
    r"reqeditorrole|reqorgadmin|ensuresignedin|accesscontrol|mustbeadmin)"
)
# v := parent.Group("/path", mwA, mwB)   OR   g.Group("/x")
_GO_GROUP = re.compile(r"\b(\w+)\s*:?=\s*(\w+)\.(?:Group|PathPrefix|Party|Subrouter)\s*\(([^)]*)\)")
# g.Use(mwA, mwB)
_GO_USE = re.compile(r"\b(\w+)\.Use\s*\(([^)]*)\)")


def go_group_auth(src: str) -> dict[str, AuthVerdict]:
    """Return router-var -> AuthVerdict for groups whose middleware chain enforces auth.

    Resolves a child group's gate by inheriting from its parent receiver, and folds in any
    .Use(authMW) applied to a var. Keyword-driven (approximate), but now tracks the chain.
    """
    parents: dict[str, str] = {}          # child var -> parent var
    base_path: dict[str, str] = {}
    gated: dict[str, list[str]] = {}       # var -> evidence lines
    for m in _GO_GROUP.finditer(src):
        child, parent, args = m.group(1), m.group(2), m.group(3)
        parents[child] = parent
        ps = _STR_RE.findall(args)
        if ps:
            base_path[child] = ps[0]
        if _AUTH_KEYWORD.search(args):
            gated.setdefault(child, []).append(f"group {child}=~{parent}.Group(...<auth middleware>)")
    for m in _GO_USE.finditer(src):
        var, args = m.group(1), m.group(2)
        if _AUTH_KEYWORD.search(args):
            gated.setdefault(var, []).append(f"{var}.Use(<auth middleware>)")

    def inherited(var: str, seen: set[str]) -> list[str]:
        if var in seen:
            return []
        seen.add(var)
        ev = list(gated.get(var, []))
        if var in parents:
            ev += inherited(parents[var], seen)
        return ev

    out: dict[str, AuthVerdict] = {}
    allvars = set(parents) | set(gated) | set(base_path)
    for var in allvars:
        ev = inherited(var, set())
        if ev:
            out[var] = AuthVerdict("gated", 75, "go-middleware-chain", ev)
    return out


# --------------------------------------------------------------------------- Python
_PY_ADD_MW = re.compile(r"\.add_middleware\s*\(\s*([A-Za-z_][\w.]*)")
_PY_MW_STACK = re.compile(r"Middleware\s*\(\s*([A-Za-z_][\w.]*)")


def python_global_gates(root: str) -> list[Gate]:
    """app.add_middleware(<AuthMiddleware>) / Middleware(<AuthMiddleware>) => global gate /**."""
    gates: list[Gate] = []
    skip = {".git", ".venv", "venv", "node_modules", "__pycache__", "tests", "test", ".tools"}
    for dp, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            if not f.endswith(".py"):
                continue
            fp = os.path.join(dp, f)
            try:
                src = open(fp, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for rx in (_PY_ADD_MW, _PY_MW_STACK):
                for m in rx.finditer(src):
                    cls = m.group(1)
                    if _AUTH_KEYWORD.search(cls):
                        rel = os.path.relpath(fp, root)
                        gates.append(Gate("/**", "gated", "starlette-middleware",
                                          f"{rel}: add_middleware({cls})", -50))
    return gates


# --------------------------------------------------------------------------- scoring
_FRONTIER_SCORE = 30     # only "it's in a reachable file" with no gate signal


def score(path: str, gates: list[Gate], frontier_hit: bool, legacy=None) -> AuthVerdict:
    """Calibrated verdict+evidence for one entrypoint path given the compiled gate map."""
    g = match_gate(path or "", gates) if path else None
    if g is not None:
        base = 90 if g.verdict == "pre-auth" else 85
        if g.specificity <= -50:       # default/anyRequest/global gate, less certain
            base -= 15
        return AuthVerdict(g.verdict, base, g.method, [g.evidence])
    if legacy is False:
        return AuthVerdict("gated", 60, "legacy-keyword", ["authhints keyword match in handler/receiver"])
    if legacy is True:
        return AuthVerdict("pre-auth", 60, "legacy-open-marker", ["authhints explicit open marker"])
    if frontier_hit:
        return AuthVerdict("unknown", _FRONTIER_SCORE, "frontier-only",
                           ["in a reachable file but no auth gate resolved (UNVERIFIED pre-auth)"])
    return AuthVerdict("unknown", 15, "no-signal", ["no auth gate and not on the reachability frontier"])


def compile_gates(root: str, languages: list[str]) -> list[Gate]:
    gates: list[Gate] = []
    if "java" in languages:
        gates += java_security_gates(root)
    if "python" in languages:
        gates += python_global_gates(root)
    # Go gates are per-file (router vars are file-local), handled by the Go extractor directly.
    return gates
