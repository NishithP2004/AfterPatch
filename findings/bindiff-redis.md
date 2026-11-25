# Ghidra-headless BinDiff — Redis 7.4.1 (unpatched) vs 7.4.2 (patched)

**Pipeline proof for the memory-safety / database-target lens.** Given a patched vs unpatched
build of a binary target, `patchintel bindiff` runs Ghidra `analyzeHeadless` on both and diffs
per-function **instruction-mnemonic-sequence hashes** to localize the functions a release changed
— i.e. where the silent fix is. This is a BinDiff-equivalent that is reliably scriptable headless
with stock Ghidra (no BinDiff plugin / BSim server needed).

**Date:** 2026-11-25 (box). **Scope:** STATIC/LOCAL — built both binaries locally from the Redis
source at two adjacent release tags; analyzed them offline. No live system, no exploitation.

## Toolchain reality on the box
- **Ghidra 12.2 installed** (`analyzeHeadless`), driven headless. Ghidra 12.2 needs a **recent
  JDK** — it rejects JDK 21 ("unsupported java version"); **JDK 25** works and the module
  auto-selects the newest JDK under `/usr/lib/jvm`.
- Ghidra 12.x runs `.py` scripts via **PyGhidra (CPython)**, which was not provisioned; the export
  script is therefore written as a **Java GhidraScript** (`scripts/bindiff/FunctionHashExport.java`),
  which needs no extra setup. (Honest note: that pivot was necessary — the Jython-style `.py`
  post-script does not run on stock 12.2.)
- Redis built from source with `gcc`/`make` at tags **7.4.1** and **7.4.2** (`-g`, no TLS).

## Target pair & why
`7.4.1 -> 7.4.2` isolates exactly two security fixes (18 commits between tags):
- **CVE-2024-46981** — Lua GC use-after-free (`EVAL` scripting).
- **CVE-2024-51741** — malformed ACL selector key-pattern crash.

## Result
`redis-server` old/new: **5915 / 5920 functions**; **96 changed**, 430 added, 425 removed.
(The large added/removed counts are build churn — independent compilation reorders/renames static
helpers and shifts inlining, so many `*.constprop`/`*.isra` thunks look added/removed. The
**96 same-name, different-hash** functions are the real signal.)

The diff cleanly **localized both fixes** among the changed set:

- **CVE-2024-51741 (ACL):** `ACLSetSelector` (ninsn 347→345), `ACLStringSetUser` (151→181),
  `ACLLoadFromFile` (103→128), `ACLCheckAllUserCommandPerm` (141→152),
  `ACLUserCheckCmdWithUnrestrictedKeyAccess`, `ACLAppendUserForLoading`. `ACLSetSelector` is the
  function the upstream fix commit ("Fix Read/Write key pattern selector") touches. ✔ localized.
- **CVE-2024-46981 (Lua GC):** `freeLuaScriptsAsync`, `freeLuaScriptsSync`, `lazyFreeLuaScripts`,
  `scriptingReset`, `scriptingRelease`, `luaEngineFreeCtx` — the Lua lifecycle/GC functions the
  fix reworks. ✔ localized.

The ranker surfaces these high because the names hit sink/entry hints (`acl`, `lua`, `key`).

## Verdict vs the ZDC 0-click unauth bar — UNVERIFIED / NO-GO for this pair
The pipeline **works and localizes real silent fixes**, which is the capability asked for. But
both of these CVEs are **post-authentication** (ACL config and `EVAL` scripting both require an
authenticated connection), so **neither clears the ZDC pre-auth bar**. This run proves the lens,
not a competition bug. The pair was chosen for a clean, well-understood diff — not because it is
unauth-reachable.

**This is a lens, not a trigger:** a localized function still needs manual RE + fuzzing to decide
reachability and build a primitive. To aim at a ZDC-eligible result, point the same pipeline at a
Redis/PostgreSQL release that fixed a **pre-auth** parser/protocol bug (RESP parser, inline
command parsing, cluster bus) and diff those functions instead.

## Reproduce
```bash
cd patch-intel && . .venv/bin/activate && export PYTHONPATH=.
# (binaries built under /workspace/zeroday-cloud/bindiff-build/redis-7.4.{1,2}/src/redis-server)
python -m patchintel.cli bindiff \
  --old /workspace/zeroday-cloud/bindiff-build/redis-7.4.1/src/redis-server \
  --new /workspace/zeroday-cloud/bindiff-build/redis-7.4.2/src/redis-server \
  --limit 60
```
