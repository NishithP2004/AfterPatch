# Tier 3.7 — Triage polish

New module `patchintel/triage.py` + rules file `patchintel/rules/false-leads.json` + `patchintel triage`.

## 1. Confidence tiers with explicit evidence
Every finding is classified into one of three tiers, each carrying the evidence that justifies it:
- **proven-flow** — a taint path reaches this sink (strongest).
- **frontier-file-only** — the sink's file is in the pre-auth frontier (reachable without auth) but
  no end-to-end flow was proven.
- **regex-only** — a pattern match with no reachability evidence (weakest).
Tier contributes to the final score and is surfaced so a human triager sees *why* a finding ranks
where it does.

## 2. Known-false-lead auto-demotions (`rules/false-leads.json`)
Recurring non-bugs are demoted with a stated reason so they stop crowding the top of the ranking.
Shipped rules (JSON — the repo has no yaml dependency):
- **fluentbit-in-exec-by-design** — Fluent Bit `in_exec`/`out_exec` run operator-configured commands
  by design; not attacker input.
- **c-kernel-csrc-overflag** — vLLM-style `csrc/`/`kernels/`/`.cu` compute kernels over-flag on
  `format_str`/`unsafe_free`/overflow sinks; not a network pre-auth surface.
- **guard-removed-generic-token** — guard-removal flagged on a generic token (`token/verify/check/
  auth`) with no corroborating evidence (demoted only when there's no reachability evidence).
- **test-and-fixture-code** — sinks in test/fixture/example code, not a shipped request path.

## 3. Corpus-match signal (public PoC / HackerOne)
A finding whose file or sink class matches a known public PoC / HackerOne report in the built corpus
gets a ranking boost (file match +25, sink-class match +10). EPSS/KEV weighting is already wired
elsewhere; this adds the "someone has published an exploit for this area" signal.

## Validated
- **Unit tests** cover all three tiers, each demotion rule (fluent-bit, csrc kernel, guard-removal
  needs-no-evidence gate, test-code), the corpus-match boost math, and end-to-end ranking (a frontier
  finding outranks a demoted fluent-bit one).
- **Live on vLLM**: of 1,932 findings, **862 were auto-demoted** (test/fixture code) and pushed to
  ranks 254–1931, clearing the top of the list for higher-signal findings.

```bash
patchintel triage <repo>                 # tiers + false-lead demotions
patchintel triage <repo> --with-corpus   # also add the public-PoC/H1 corpus-match signal
```

## Honest scope
Tiering uses the frontier/flow evidence passed in; when `authmap` can't map a target's routes (e.g.
vLLM's non-standard surface) findings land as regex-only — correctly conservative. `.cu` files aren't
in the sink scanner's glob set yet, so the csrc rule currently fires on `.cpp`/`.cc` kernels rather
than `.cu`; the rule is in place for when `.cu` is added to the scanner.
