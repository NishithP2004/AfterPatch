"""Tier 1.1: calibrated auth-boundary resolver (gate maps + evidence + scoring)."""
from afterpatch import authmodel as A


def test_glob_matching():
    gates = [A.Gate("/public/**", "pre-auth", "m", "e", A._specificity("/public/**")),
             A.Gate("/**", "gated", "m", "e", -100)]
    assert A.match_gate("/public/x/y", gates).verdict == "pre-auth"
    assert A.match_gate("/admin", gates).verdict == "gated"      # falls to /** default


def test_java_spring_security(tmp_path):
    (tmp_path / "SecurityConfig.java").write_text(
        """
        @Configuration
        public class SecurityConfig {
          SecurityFilterChain chain(HttpSecurity http) {
            http.authorizeHttpRequests(a -> a
              .requestMatchers("/public/**", "/health").permitAll()
              .requestMatchers("/api/admin/**").hasRole("ADMIN")
              .anyRequest().authenticated());
            return http.build();
          }
        }
        """)
    gates = A.java_security_gates(str(tmp_path))
    methods = {g.glob: g.verdict for g in gates}
    assert methods["/public/**"] == "pre-auth"
    assert methods["/health"] == "pre-auth"
    assert methods["/api/admin/**"] == "gated"
    assert methods["/**"] == "gated"               # anyRequest().authenticated()
    # scoring: a public path is confidently pre-auth with evidence
    v = A.score("/public/thing", gates, frontier_hit=True)
    assert v.verdict == "pre-auth" and v.score >= 85 and v.evidence


def test_webxml_security_constraint(tmp_path):
    d = tmp_path / "WEB-INF"; d.mkdir()
    (d / "web.xml").write_text(
        """<web-app><security-constraint>
             <web-resource-collection><url-pattern>/secure/*</url-pattern></web-resource-collection>
             <auth-constraint><role-name>admin</role-name></auth-constraint>
           </security-constraint></web-app>""")
    gates = A.java_security_gates(str(tmp_path))
    g = [x for x in gates if x.method.startswith("web.xml")]
    assert g and g[0].verdict == "gated" and g[0].glob == "/secure/**"


def test_go_group_middleware_chain():
    src = '''
    func setup(r *gin.Engine) {
        api := r.Group("/api")
        authed := api.Group("/v1", AuthMiddleware())   // gated here
        authed.GET("/secret", h)
        deep := authed.Group("/deep")                   // inherits parent gate
        deep.POST("/x", h)
        open := r.Group("/public")
        open.GET("/ping", h)
    }'''
    m = A.go_group_auth(src)
    assert "authed" in m and m["authed"].verdict == "gated"
    assert "deep" in m and m["deep"].verdict == "gated"   # inherited up the chain
    assert "open" not in m                                 # no auth middleware


def test_go_use_middleware():
    src = 'g := r.Group("/x")\n g.Use(RequireAuth())\n g.GET("/y", h)'
    m = A.go_group_auth(src)
    assert m["g"].verdict == "gated"


def test_python_middleware_gate(tmp_path):
    (tmp_path / "app.py").write_text(
        "app.add_middleware(JWTAuthMiddleware)\napp.add_middleware(CORSMiddleware)\n")
    gates = A.python_global_gates(str(tmp_path))
    assert any(g.glob == "/**" and g.verdict == "gated" for g in gates)
    # CORS (non-auth) must NOT create a gate
    assert all("CORS" not in g.evidence for g in gates)


def test_scoring_tiers():
    # no gate, on frontier -> low-confidence unknown (UNVERIFIED pre-auth)
    v = A.score("/x", [], frontier_hit=True, legacy=None)
    assert v.verdict == "unknown" and v.score == A._FRONTIER_SCORE
    # legacy keyword gate, no compiled gate -> medium confidence gated
    v2 = A.score("/x", [], frontier_hit=True, legacy=False)
    assert v2.verdict == "gated" and 50 <= v2.score < 85
