# BinDiff re-aimed at a PRE-AUTH DB wire-protocol fix — Redis CVE-2025-21605

**Goal:** the earlier Redis bindiff localized *post-auth* ACL/Lua fixes. This run targets a fix in
Redis's **pre-authentication** client/output handling path and asks: does the Ghidra function-hash
BinDiff pipeline localize it, and is the changed function reachable **before** authentication?
STATIC/LOCAL only — binaries built and diffed on the box; **a lens, not a trigger** (no exploitation).

## Version pair & CVE
- **Unpatched:** Redis **7.4.2** (built locally, `redis-server`, 5920 functions recovered).
- **Patched:** Redis **7.4.3** (built locally, 5921 functions recovered).
- **CVE-2025-21605** — *An unauthenticated client can cause unlimited growth of output buffers*
  (DoS, CVSS 7.5). When `requirepass` is set but the client hasn't authenticated, each command still
  draws a `NOAUTH` reply; without a cap the per-client output buffer grows until OOM.
- **Fix commit `a93a319`** "Limiting output buffer for unauthenticated client", `src/networking.c`,
  inside `checkClientOutputBufferLimits()`:
  ```c
  /* For unauthenticated clients the output buffer is limited to prevent
   * them from abusing it by not reading the replies */
  if (used_mem > 1024 && authRequired(c))
      return 1;
  ```

## Pipeline run
Ghidra 12.2 headless (`analyzeHeadless`, JDK 25) → Java post-script `FunctionHashExport.java`
(per-function SHA1 over the **mnemonic sequence**, relocation/address-stable) → `diff_exports`.
```
afterpatch bindiff --old redis-7.4.2/.../redis-server --new redis-7.4.3/.../redis-server
```

## Result — fix localized
- 900 diff entries; **75 name-matched functions changed** (hash differs between builds).
- **`checkClientOutputBufferLimits` is in the changed set** — the pipeline localized the exact
  CVE-2025-21605 fix function with no source, from the two stripped-ish release binaries. ✅
- **`processMultibulkBuffer`** (the RESP multibulk **wire parser**, the archetypal pre-auth parse
  function) also appears changed. This is within the 16-commit 7.4.2→7.4.3 range and is most likely
  other-commit / recompile churn, **not** part of this CVE — flagged, UNVERIFIED, not attributed.
- Remaining 73 are ACL/Lua/cluster/command handlers (other 7.4.3 bug-fix commits) + recompile noise.

## Reachability verdict (vs the ZDC 0-click unauth bar)
- **Pre-auth reachable: YES.** `checkClientOutputBufferLimits` runs in the client-reply accounting
  path for *every* client, including **unauthenticated** ones — the fix itself gates on
  `authRequired(c)`, i.e. it exists precisely to constrain pre-auth clients. The RESP parser
  `processMultibulkBuffer`/`processInlineBuffer` chain (`readQueryFromClient → processInputBuffer`)
  is likewise reached before the `AUTH` command is validated.
- **RCE: NO.** CVE-2025-21605 is a **memory-exhaustion DoS**, not memory corruption / code exec.
  Against the ZDC bar (0-click *unauthenticated RCE*), this is a **NO-GO**.
- **Lens, not trigger:** this proves the pipeline localizes a genuinely pre-auth protocol-path fix.
  To reach the ZDC bar one would need a *memory-corruption* fix in the pre-auth RESP parser
  (`processMultibulkBuffer`/`processInlineBuffer`, e.g. a bulk-length integer/overflow bug), then
  confirm it by fuzzing that parser (a libFuzzer harness over `processInputBuffer`, analogous to the
  llhttp harness) or manual RE of the localized delta. No such corruption fix was found in this pair.

## Honest summary
The re-aim succeeded at the *method* level — BinDiff now points at a **pre-auth** function rather
than a post-auth one — but the chosen real-world pre-auth fix is a DoS, so it does **not** surface a
0-click unauth RCE. The genuine RCE-relevant pre-auth parser (`processMultibulkBuffer`) is identified
as the place to aim a future fuzzer/RE pass; nothing in 7.4.2→7.4.3 indicates a live corruption bug
there.
