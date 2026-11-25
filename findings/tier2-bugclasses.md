# Tier 2.4 — First-class bug-class detectors with reachability ranking

New module `bugclasses.py` + `afterpatch bugscan`. Beyond the command-exec-centric `sinks`
inventory, this emits richer, **context-aware** findings per weakness class, each ranked by
pre-auth reachability (frontier) and **demoted when a mitigating guard is in-scope**.

## Classes & coverage
- **insecure_deserialization** — Python `pickle/cloudpickle/dill.loads`, `yaml.load`,
  `jsonpickle.decode`, and a `__reduce__` **gadget** def; Go `gob.NewDecoder`; Java
  `readObject`/`XMLDecoder`; **Ruby `Marshal.load`/`YAML.load`**; **.NET `BinaryFormatter`/
  `LosFormatter`/`NetDataContractSerializer`/`SoapFormatter`** + Json.NET `TypeNameHandling`.
- **ssrf** — py/go/java/js http clients; **demoted** when an allowlist/validate/is-private guard
  is in the enclosing function; **escalated** when redirects are explicitly followed
  (`allow_redirects=True`, `setInstanceFollowRedirects(true)`, `CheckRedirect`).
- **ssti** — Jinja2 `render_template_string`/`from_string`, **Thymeleaf** `templateEngine.process`,
  **Freemarker**, **Velocity** `evaluate/mergeTemplate`, Go `template.*`; escalated when a
  request-param source is in scope.
- **path_traversal_zipslip** — archive `extractall/extract/unzip/ZipEntry/tar` **without** a
  path-normalization guard (`realpath`/`commonpath`/`startswith`/`getCanonicalPath`/`normalize`).
- **auth_bypass** (first-class) — auth guards **removed** across history, via git pickaxe over
  auth-guard tokens on net-deletions (reuses the regreSSHion/guard-removed machinery).

Each finding carries `score`, `reachable_unauth`, `guard_present`, `request_tainted`, and
`evidence[]`, so the un-guarded, request-tainted, pre-auth findings sort to the top.

## Validation (measured)
- **vLLM:** 216 findings — 30 insecure_deserialization (incl. the known `pickle.loads` surface in
  `distributed/.../ipc_engine.py` and `shm_object_storage.py`), 178 ssrf, 4 ssti, 4 zip-slip; 187
  are request-tainted. (SSRF over-matches on the broad http-client regex — guard/frontier/
  request-taint demotion is what makes the ranking usable; honest caveat.)
- **OpenSSH:** the auth_bypass pass surfaces 1 guard-removal candidate (`authenticate` token
  net-removed in `auth.h`, commit dbb339f01) — a triage lead, intent must be verified.
- **Guard demotion proven** in `tests/test_bugclasses.py`: an unguarded `extractall` outranks a
  path-normalized one; an allowlist-guarded SSRF is demoted.

## CLI
```bash
afterpatch bugscan <repo>                      # all classes, reachability-ranked
afterpatch bugscan <repo> --bug-class ssrf     # one class
afterpatch bugscan <repo> --no-authbypass      # skip the history pass
```

## Honest gaps
Regex + a ±40-line window for guard context (not full dataflow), so guard detection is
best-effort; a guard in a called helper is missed. SSRF/zip-slip precision depends on the
frontier + request-taint signals, not a proven source->sink path (use `scan`'s summary taint
for that). Ruby/.NET/JS are regex-only (no tree-sitter grammar wired for those yet).
