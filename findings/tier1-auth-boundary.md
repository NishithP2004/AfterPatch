# Tier 1.1 — Trustworthy, calibrated auth boundary (with evidence)

**What changed.** The per-route auth signal was a tri-state guess (`authhints`: gated/open/unknown).
It is now a **calibrated 0-100 score with a verdict and human-readable EVIDENCE** (`authmodel.py`),
so a triager can trust *why* a route is pre-auth or gated. The old tri-state stays available for
comparison (`legacy_tristate` in `authscore`, `legacy=` arg to `authmodel.score`).

## New per-framework gate resolvers (path-glob -> auth map)
- **Java / Spring Security** (`java_security_gates`): parses fluent config beans —
  `.authorizeHttpRequests()/.authorizeRequests()` with `.requestMatchers(...)`/`.antMatchers(...)`/
  `.mvcMatchers(...)` chained to `.permitAll()` (pre-auth) / `.authenticated()`/`.hasRole()`/
  `.hasAuthority()`/`.denyAll()` (gated) / `.anyRequest()...` (default gate). Compiled into
  `(glob, verdict, evidence)` with Ant-style `**`/`*` glob matching; most-specific gate wins.
- **Java / web.xml** (`_webxml_gates`): `<security-constraint>` `<url-pattern>` + `<auth-constraint>`
  -> gated (empty auth-constraint = deny-all; with `<role-name>` = role-gated).
- **Go / middleware chains** (`go_group_auth`, wired into the Go extractor): resolves middleware
  applied at `Group(...)`/`.Use(...)` by tracking the router receiver **up the parent chain** — a
  child group inherits its parent's gate. Routes registered on a gated var are now `gated`.
- **Python / middleware** (`python_global_gates`): `app.add_middleware(<AuthMiddleware>)` /
  `Middleware(<AuthMiddleware>)` whose class name matches an auth keyword -> global `/**` gate.
  Non-auth middleware (e.g. `CORSMiddleware`) is correctly ignored.

## Calibrated scoring (confidence, not probability)
| situation | verdict | score |
|-----------|---------|-------|
| explicit `permitAll` / open marker matched | pre-auth | 90 |
| specific gate matched (`authenticated`/`hasRole`/web.xml) | gated | 85 |
| only a default/`anyRequest`/global gate matched | (that verdict) | 70 |
| no compiled gate, legacy keyword gate in body/receiver | gated | 60 |
| no gate, on reachability frontier | unknown (UNVERIFIED pre-auth) | 30 |
| no gate, not on frontier | unknown | 15 |

Every entrypoint now carries `auth: {verdict, score, method, evidence[]}`.

## Validation (before vs after)
Measured with `patchintel langscan` / `authscore` on the cloned targets:
- **Tomcat (Java, 92 entrypoints):** the resolver found **16 gate-map entries** (bundled webapp
  SecurityConfig/web.xml). Calibrated verdicts: 8 pre-auth (the Coyote `request_parser`
  container entries — correctly high-confidence pre-auth *with evidence*), 84 unknown. No
  regression vs legacy (legacy: 8 open / 84 unknown); the gain is per-entry evidence + scores.
- **Grafana (Go, 571 entrypoints):** middleware-chain + keyword resolution classifies **303 gated
  (with evidence) / 268 unknown**; the 268 unknowns now carry an explicit
  "UNVERIFIED pre-auth, frontier-only, score 30" tag so they are triaged *below* confident verdicts
  instead of inflating the pre-auth count.
- **Spring-app FP reduction** (the documented miss this closes) is proven on synthetic fixtures in
  `tests/test_authmodel.py` (a `permitAll`/`hasRole`/`anyRequest` config and a `web.xml`
  constraint): routes under `authenticated()`/`hasRole()`/`<auth-constraint>` that the old model
  left `unknown` (and histsweep treated as *potential pre-auth*) are now `gated` with evidence.
  **Honest gap:** none of the currently-cloned targets is a Spring-Security webapp, so the live
  numeric FP drop is demonstrated on fixtures, not a cloned target.

## Honest limitations (updated)
- Go router-var tracking is file-local; a middleware applied in a different file than the route
  registration is still missed. Spring resolver is regex over the fluent chain — a config split
  across helper methods, or `SecurityFilterChain` built via a custom DSL, can be missed (stays
  `unknown`, score 30, never a false "gated"). Field/method-level programmatic checks
  (`SecurityContextHolder`) are not modelled.

## CLI
```bash
patchintel authscore <repo>            # gate map + non-gated entrypoints, scored, with evidence
patchintel authscore <repo> --all      # include gated entrypoints too
```
