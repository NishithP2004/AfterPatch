# Zero Day Cloud 2026 — Go/Java target sweep (extractor validation)

Static/local source review only. No servers started, no exploitation, nothing pushed/contacted.
Target-list facts fetched from the official repo over my box's network (the user's computer is offline).
Repos under `/workspace/zeroday-cloud/targets`.

## 1. Go/Java targets on the official list + selection

- **Go:** grafana ($10k auth / $40k unauth), prometheus ($40k), kubernetes/kubelet ($40k) + k8s api ($80k),
  containerd (closed), gvisor (escape), nvidia-container-toolkit (closed), docker (closed).
- **Java:** springboot ($40k), tomcat ($75k).

**Selected:** `grafana` (Go) + `apache/tomcat` (Java).
- Grafana: the most web-app-like Go HTTP server (:3000), rich handler + auth-middleware surface, RCE history;
  unauth RCE explicitly in scope. Best fit for auth-boundary+sink.
- Tomcat: a self-contained servlet-container server repo (servlets + the classic Java deserialization-RCE
  surface) — directly scannable; exercises the Java servlet + deser arms.
- **Not scanned:** Spring Boot — like FastAPI it's a framework-stack target (Spring Framework + Jackson +
  embedded Tomcat) spread across repos, not one app repo; `@Mapping` route-arm validation would need a
  concrete Spring app. Prometheus/kubelet/k8s: Go, viable but Grafana is the richer handler surface.

## 2–3. Results (versions, candidates, evidence)

### Grafana (Go) @ commit `924ca635` (2026-11-24), 7,293 Go files
- **Go extractor:** 222 entrypoints (196 http_route + 26 http_handler) across 126 files.
  - Honest read: a large **UNDER-count** — Grafana routes via a custom `routing.RouteRegister`
    (`.Get/.Post` on its own interface) and HTTP-API wiring the extractor's selector set
    (HandleFunc/Handle/GET/POST on gin/echo/chi/mux) only partially matches. Real route count is far higher.
- **Sinks (after dropping the noisy SSTI rule and filtering to `pkg/` non-test):**
  - `os_command`: **1** real — `pkg/plugins/backendplugin/grpcplugin/client.go:95`
    `cfg.Cmd = exec.Command(executablePath, descriptor.executableArgs...)`. This launches a **backend
    plugin** binary; `executablePath` comes from an installed plugin descriptor. The target README
    **disables plugin installation / external plugin mgmt / unsigned plugins** → not attacker-controlled.
  - `unsafe_deser`: 25, all `yaml.Unmarshal`/`gob` of **operator-provisioned config files**
    (`pkg/services/provisioning/*/config_reader.go`) or internal cache (`pkg/util/xorm/core/core.go`).
    Go `yaml.Unmarshal`/`json.Unmarshal` are **type-safe, not code-exec sinks** (unlike Python `yaml.load`).
  - No attacker-reachable exec/deser path.
- **Grafana verdict: no unauth RCE candidate from the tool.** (Grafana's real RCE history — SSTI in
  specific panels, datasource/plugin-proxy SSRF, the CVE-2024-9264 SQL-Expressions duckdb RCE which was
  *authenticated* — are feature/logic bugs the regex sink layer can't localize.)

### Apache Tomcat (Java) @ commit `0fcc9f5` (2026-11-24), 3,281 Java files
- **Java extractor:** 87 entrypoints, **all `servlet`** (doGet/doPost/service), 0 false `@Mapping`
  (correct — Tomcat is a servlet container, no Spring annotations). The servlet arm works.
  - Miss: the true HTTP entry is the **Coyote connector → CoyoteAdapter.service()** (request parsing),
    not a `doGet` — the extractor doesn't model the connector/processor (same blind spot as C daemons).
- **Sinks — high false-positive rate:**
  - `os_command`: 3, **all FALSE POSITIVES** — `javaLangClassNames.add("ProcessBuilder")` string
    literals in `java/jakarta/el/ImportHandler.java:190-220` (the regex matched the class *name* in a string).
  - `unsafe_deser`: 124, mostly `import java.io.ObjectInputStream`, `private void readObject(ObjectInputStream)`
    method *definitions*, and classes' own Serializable `readObject` (standard, safe) — not dangerous call sites.
  - `jndi`: 67, mostly FALSE POSITIVES — `lookupMap.get(...)`, `MethodHandles.lookup()`, `Scope.lookupMap`
    (the `\.lookup` regex is too broad); real `context.lookup("comp/env")` is internal, not attacker-fed.
- **Manual trace of the genuine deser-RCE surface (what the tool *should* have ranked):**
  - Session persistence: `java/org/apache/catalina/session/StoreBase.java:229` + `StandardManager.java:146`
    build a `CustomObjectInputStream` over **disk** session data (SESSIONS.ser / configured Store) — attacker
    must already write the store file; not a network/unauth path.
  - Cluster replication: `java/org/apache/catalina/tribes/io/XByteBuffer.java:735`
    `new ObjectInputStream(instream)` (+ `ha/session/DeltaSession/DeltaManager` `stream.readObject()`) —
    deserializes session state received over the **Tribes cluster TCP channel**. This IS a network-fed
    `readObject` (classic Java deser RCE) — **but clustering is OFF by default** (`<Cluster>` must be
    configured), so the receiver isn't listening in a default Tomcat, and a usable gadget must be on the
    classpath (default Tomcat ships few). Config-gated.
  - Other Tomcat unauth-RCE classes (CGIServlet, DefaultServlet `readonly=false` + partial-PUT /
    CVE-2025-24813, JMX) are all **non-default config**.
- **Tomcat verdict: no default-on unauth RCE candidate.** The real deser surfaces are config-gated
  (clustering / session store / CGI / writable DefaultServlet) + gadget-dependent.

## 4. Go/no-go on top leads + extractor quality

### Cross-target ranking (honest)
| # | target | best lead | attacker-controlled? | default-on? | go/no-go vs 0-click UNAUTH RCE |
|---|--------|-----------|----------------------|-------------|-------------------------------|
| 1 | Tomcat | Tribes cluster `ObjectInputStream.readObject` (XByteBuffer.java:735) | yes, IF cluster port reachable | **No** (clustering off by default) + gadget needed | **No-go** |
| 2 | Tomcat | session-store `CustomObjectInputStream` (StoreBase.java:229) | no (disk-fed) | n/a | **No-go** |
| 3 | Grafana | plugin subprocess `exec.Command` (grpcplugin/client.go:95) | no (plugin install disabled) | n/a | **No-go** |

No lead meets the 0-click unauthenticated RCE bar on a default deployment.

### Extractor-quality assessment (this sweep doubles as validation)

**Go extractor**
- Entrypoints: catches stdlib/gin/echo/chi/mux patterns + `(w,r *http.Request)` sigs; **misses custom
  routers** (Grafana `RouteRegister`, gorilla subrouter-via-variable, gRPC service registration) → big
  route UNDER-count. *Fix:* pluggable framework adapters / detect `.Get/.Post(...)` method-chains on
  router-typed receivers.
- Sinks: the **`ssti` rule is unusable** (`\.Parse` / `\.Execute` / `template.New` matches `url.Parse`,
  `flag.Parse`, `baggage.Parse`, any `.Execute`). *Fix:* require `text/template`/`html/template` +
  `.Execute` fed by a `template.New().Parse(<string>)` with non-constant input; drop bare `.Parse`.
- `unsafe_deser` mislabels Go `yaml.Unmarshal`/`json.Unmarshal` as code-exec (they're type-safe). *Fix:*
  downgrade; Go deser-RCE is essentially `encoding/gob` into interface types + reflection, or `gopkg.in/yaml`
  only with custom `UnmarshalYAML` gadgets — much narrower.
- No per-route auth model → `in_preauth_file`/EP-FILE proximity is near-meaningless on large Go files.

**Java extractor**
- Servlet arm works (doGet/doPost/service); `@Mapping` arm untested here (needs a Spring target).
- Sink FPs are the main problem: `os_command` matches the class name in **strings/comments**;
  `unsafe_deser` matches **imports + method definitions + self-`readObject`**; `jndi` matches `lookupMap`
  / `MethodHandles.lookup`. *Fixes:* match call syntax only — `Runtime.getRuntime().exec(` / `new ProcessBuilder(`;
  flag `new (Custom)?ObjectInputStream(` constructions and `.readObject()` **calls** while excluding a class's
  own `private void readObject(ObjectInputStream)`; scope JNDI to `(Initial|Dir)Context ... .lookup(` / `javax.naming`.
- Misses the connector/Adapter request-processor entry (model servlet containers like C daemons: a
  "request_parser" entrypoint for `service(Request,Response)`).
- No per-route auth model → `servlet` entrypoints are a review surface, not a pre-auth verdict.

## 5. Overall read

Both Go and Java targets are **no-go** for the unauth RCE bar via this tool: Grafana's one real exec sink is
behind the (disabled) plugin system, and Tomcat's genuine deser-RCE surface is config-gated (clustering off
by default) and gadget-dependent. The extractors are useful for **enumerating entrypoints and surfacing exec
sinks**, but — with no auth model and noisy language sink rules — they produce *review surfaces, not
verdicts*, and need a human auth+exec trace on every lead (as done here). The concrete sink-precision and
custom-router fixes above are the highest-value tool improvements. Recommendation stands: treat patch-intel
as the durable deliverable; a Dec-1 unauth-RCE submission is not realistically on the table from these leads.
