"""Signal-handler async-safety detector (C) — the regreSSHion / CVE-2006-5051 bug class.

A signal handler that (transitively) calls an async-signal-unsafe function (syslog, malloc,
free, the printf/stdio family, ...) is a classic remote-DoS / potential-RCE primitive when
the handler can fire on attacker-controlled timing (e.g. sshd's SIGALRM LoginGraceTime race).
This is NOT a source->sink dataflow bug, so the generic sink inventory misses it; this module
closes that gap by modelling the signal-handler call graph directly.
"""
from __future__ import annotations
import os
from dataclasses import dataclass, asdict

from . import ts
from .langs.base import iter_files, read_bytes

# async-signal-unsafe functions (subset of POSIX; the ones that matter for RCE/DoS)
UNSAFE = {
    "syslog", "vsyslog", "openlog", "closelog",
    "malloc", "calloc", "realloc", "free", "reallocarray",
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf",
    "vsprintf", "vsnprintf", "fputs", "fputc", "fwrite", "fopen", "fclose",
    "exit", "gethostbyname", "getpwnam", "getaddrinfo", "setlocale",
    "localtime", "strdup", "asprintf", "vasprintf",
}
# signals whose delivery an unauthenticated remote peer can influence the timing of
REMOTE_TIMED_SIGNALS = {"SIGALRM", "SIGCHLD", "SIGPIPE", "SIGIO", "SIGURG"}


@dataclass(slots=True)
class SigFinding:
    handler: str
    signal: str
    unsafe_fn: str
    call_path: str
    file: str
    lineno: int
    remote_timed: bool
    score: int


def _fn_name(node, src):
    decl = node.child_by_field_name("declarator")
    cur, seen = decl, 0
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


def _called_names(body_node, src):
    names = []
    for n in ts.walk(body_node):
        if n.type == "call_expression":
            f = n.child_by_field_name("function")
            if f is not None and f.type == "identifier":
                names.append(ts.text(f, src))
    return names


def analyze(root: str, max_depth: int = 5) -> list[dict]:
    if not ts.available("c"):
        return []
    fn_body: dict[str, object] = {}
    fn_src: dict[str, bytes] = {}
    fn_loc: dict[str, tuple] = {}
    handlers: list[tuple[str, str, str, int]] = []  # (handler, signal, file, lineno)
    macro_alias: dict[str, str] = {}  # function-like macro name -> function it calls

    for path in iter_files(root, (".c", ".h", ".cc", ".cpp")):
        src = read_bytes(path)
        tree = ts.parse("c", src)
        if tree is None:
            continue
        rel = os.path.relpath(path, root)
        for node in ts.walk(tree.root_node):
            if node.type == "function_definition":
                name = _fn_name(node, src)
                body = node.child_by_field_name("body")
                if name and body is not None:
                    fn_body[name] = body
                    fn_src[name] = src
                    fn_loc[name] = (rel, node.start_point[0] + 1)
            elif node.type == "preproc_function_def":
                mname_n = node.child_by_field_name("name")
                val_n = node.child_by_field_name("value")
                if mname_n is not None and val_n is not None:
                    vtxt = ts.text(val_n, src).strip()
                    import re as _re
                    m = _re.match(r"([A-Za-z_]\w*)\s*\(", vtxt)
                    if m:
                        macro_alias[ts.text(mname_n, src)] = m.group(1)
            elif node.type == "call_expression":
                f = node.child_by_field_name("function")
                if f is None or f.type != "identifier":
                    continue
                fname = ts.text(f, src)
                # libc signal() + common wrappers (ssh_signal, bsd_signal, sysv_signal, xsignal...)
                if not (fname == "signal" or fname.lower().endswith("signal")):
                    continue
                args = node.child_by_field_name("arguments")
                if args is None:
                    continue
                arg_nodes = [a for a in args.children if a.type not in ("(", ")", ",")]
                if len(arg_nodes) >= 2:
                    sig = ts.text(arg_nodes[0], src).strip()
                    h = ts.text(arg_nodes[1], src).strip()
                    if sig.startswith("SIG") and h.isidentifier():
                        handlers.append((h, sig, rel, node.start_point[0] + 1))
        # sigaction struct: .sa_handler = X / .sa_sigaction = X
        for node in ts.walk(tree.root_node):
            if node.type == "init_declarator" or node.type == "assignment_expression":
                txt = ts.text(node, src)
                for key in (".sa_handler", ".sa_sigaction", "sa_handler", "sa_sigaction"):
                    if key in txt and "=" in txt:
                        rhs = txt.split("=", 1)[1].strip().rstrip(";").strip()
                        if rhs.isidentifier() and rhs not in ("SIG_DFL", "SIG_IGN", "NULL"):
                            handlers.append((rhs, "sigaction", rel, node.start_point[0] + 1))

    findings: list[SigFinding] = []
    seen = set()
    for handler, sig, hfile, hline in handlers:
        # BFS call graph from handler, record first unsafe fn reached
        stack = [(handler, [handler], 0)]
        visited = set()
        while stack:
            cur, pathlist, depth = stack.pop()
            if cur in visited or depth > max_depth:
                continue
            visited.add(cur)
            body = fn_body.get(cur)
            if body is None:
                continue
            for raw_callee in _called_names(body, fn_src[cur]):
                callee = macro_alias.get(raw_callee, raw_callee)
                if callee in UNSAFE:
                    key = (handler, sig, callee)
                    if key in seen:
                        continue
                    seen.add(key)
                    remote = any(s in sig for s in REMOTE_TIMED_SIGNALS) or sig == "sigaction"
                    loc = fn_loc.get(cur, (hfile, hline))
                    score = 60 + (30 if remote else 0) + (10 if callee in ("syslog", "malloc", "free") else 0)
                    findings.append(SigFinding(
                        handler=handler, signal=sig, unsafe_fn=callee,
                        call_path=" -> ".join(pathlist + [callee]),
                        file=loc[0], lineno=loc[1], remote_timed=remote, score=score))
                elif callee in fn_body and callee not in visited:
                    stack.append((callee, pathlist + [callee], depth + 1))

    findings.sort(key=lambda f: f.score, reverse=True)
    return [asdict(f) for f in findings]
