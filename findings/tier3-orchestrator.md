# Tier 3.6 — Cross-repo orchestrator + dedup, diff-over-time monitor

New module `afterpatch/orchestrator.py` + `afterpatch multiscan` / `afterpatch monitor`.

## Cross-repo orchestrator + dedup (`multiscan`)
Runs a queue of `(repo, pinned-ref)` targets into ONE findings DB, deduplicated by a **normalized
fingerprint of the sink's code context**. The normalization strips comments, replaces string
literals with `S` and numbers with `N`, and squeezes whitespace, keeping call structure — so
`os.system("ls "+a)` and `os.system('ls '+b)` collapse to one finding (with both locations), while
`os.system(..)` and `subprocess.run(..)` stay distinct. Each finding records every `(repo, ref,
file, line)` it was seen at and whether it spans multiple repos.

**Validated live** across Redis + vLLM (pinned HEADs, c+python): 3,755 raw sink hits collapsed to
**2,109 unique findings**, with **6 patterns shared across both repos** (e.g. `os_command`/CWE-78,
`dynamic_import`/CWE-94, `path_traversal`/CWE-22, `unsafe_free`/CWE-416). The DB is JSON and merges
across runs, so you can keep adding repos to one corpus-wide view.

```bash
afterpatch multiscan <repoA> <repoB>:<ref> ... --db findings-db.json
```

## Diff-over-time monitor (`monitor`)
Re-scans a repo at two refs using read-only `git worktree` checkouts and surfaces **only what
changed**, fingerprint-based so line-shift churn is ignored:
- **NEW sinks** — a dangerous sink that appeared (regression / new attack surface).
- **REMOVED sinks** — a sink/guard that disappeared (useful for spotting removed guards).

**Validated** by a unit test that commits a repo, adds an `os.system` sink in a second commit, and
confirms the monitor reports exactly one NEW `os_command` sink and zero removed.

```bash
afterpatch monitor <repo> <old_ref> [new_ref=HEAD]
```

## Honest scope
`multiscan` scans each repo as it sits on disk (pin the ref beforehand; the ref string is recorded
for provenance). Parallelism is not yet threaded — scans run sequentially — but the dedup DB design
is built for a parallel producer and merges incrementally, so adding a worker pool is a drop-in.
STATIC/LOCAL ONLY: reads on disk, uses throwaway local worktrees, writes a local JSON DB; no remote.
