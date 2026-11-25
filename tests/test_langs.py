"""Per-language tree-sitter extractor + sink tests (Go, C, Java)."""
import os
import tempfile
import pytest

from patchintel import ts
from patchintel.langs import get_extractor, detect_languages
from patchintel.sinks import inventory

GO = '''package main
import ("net/http"; "os/exec")
func handler(w http.ResponseWriter, r *http.Request) {
    exec.Command("sh", "-c", r.URL.Query().Get("cmd")).Run()
}
func main() { http.HandleFunc("/run", handler); http.ListenAndServe(":8080", nil) }
'''

C = '''#include <string.h>
static int helper(int x){ return x+1; }
int parse_packet(char *buf, int len){ char d[64]; strcpy(d, buf); recv(0,buf,len,0); return 0; }
int main(int c, char **v){ return parse_packet(v[1], 10); }
'''

JAVA = '''import org.springframework.web.bind.annotation.*;
public class Ctrl {
  @PostMapping("/exec")
  public String run(@RequestParam String cmd) throws Exception { Runtime.getRuntime().exec(cmd); return "ok"; }
}
'''


def _write(tmp, name, body):
    p = os.path.join(tmp, name)
    with open(p, "w") as fh:
        fh.write(body)
    return p


@pytest.mark.skipif(not ts.available("go"), reason="tree-sitter go grammar not installed")
def test_go():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "srv.go", GO)
        eps = get_extractor("go").extract_entrypoints(tmp)
        kinds = {e.kind for e in eps}
        assert "http_route" in kinds and "http_handler" in kinds
        paths = {e.path for e in eps}
        assert "/run" in paths
        sinks = inventory(tmp, langs=["go"])
        assert any(s.sink_type == "os_command" for s in sinks)


@pytest.mark.skipif(not ts.available("c"), reason="tree-sitter c grammar not installed")
def test_c():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "d.c", C)
        eps = get_extractor("c").extract_entrypoints(tmp)
        names = {e.name for e in eps}
        assert "parse_packet" in names and "main" in names
        assert "helper" not in names  # static, not an entrypoint
        sinks = inventory(tmp, langs=["c"])
        assert any(s.sink_type == "mem_unsafe" for s in sinks)


@pytest.mark.skipif(not ts.available("java"), reason="tree-sitter java grammar not installed")
def test_java():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "Ctrl.java", JAVA)
        eps = get_extractor("java").extract_entrypoints(tmp)
        assert any(e.kind == "http_route" and e.path == "/exec" for e in eps)
        sinks = inventory(tmp, langs=["java"])
        assert any(s.sink_type == "os_command" for s in sinks)


def test_detect_languages():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "a.go", GO); _write(tmp, "b.c", C); _write(tmp, "C.java", JAVA)
        counts = detect_languages(tmp)
        assert counts.get("go") and counts.get("c") and counts.get("java")


SIG_C = '''#include <signal.h>
#include <syslog.h>
static void bad_handler(int sig){ syslog(LOG_ERR, "x"); _exit(1); }
static void setup(void){ signal(SIGALRM, bad_handler); }
int main(){ setup(); return 0; }
'''


@pytest.mark.skipif(not ts.available("c"), reason="tree-sitter c grammar not installed")
def test_sigsafety():
    from patchintel import sigsafety
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "d.c", SIG_C)
        f = sigsafety.analyze(tmp)
        assert any(x["handler"] == "bad_handler" and x["unsafe_fn"] == "syslog"
                   and x["remote_timed"] for x in f)


# ---------------------------------------------------------------------------
# Sink-precision tests (call syntax, not bare identifiers)
# ---------------------------------------------------------------------------
JAVA_FP = '''import java.io.ObjectInputStream;
import javax.naming.Context;
public class Widget implements java.io.Serializable {
  // string literal that must NOT be flagged as os_command
  String label = "ProcessBuilder settings";
  // a class defining its OWN readObject must NOT be flagged as a deser sink
  private void readObject(ObjectInputStream stream) throws Exception { stream.defaultReadObject(); }
  java.util.Map<String,String> lookupMap = new java.util.HashMap<>();
  String get(String k){ return lookupMap.get(k); }           // lookupMap.get != jndi
  Object mh(){ return java.lang.invoke.MethodHandles.lookup(); } // not jndi
}
'''

JAVA_REAL = '''import java.io.ObjectInputStream;
import javax.naming.InitialContext;
public class Danger {
  void deser(byte[] b) throws Exception {
    ObjectInputStream ois = new ObjectInputStream(new java.io.ByteArrayInputStream(b));
    Object o = ois.readObject();                 // real deser sink
  }
  void jndi(String n) throws Exception {
    javax.naming.Context context = new InitialContext();
    Object o = context.lookup(n);                // real jndi sink
  }
  void cmd(String c) throws Exception { new ProcessBuilder(c).start(); } // real os_command
}
'''

GO_FP = '''package main
import ("net/url"; "flag"; "gopkg.in/yaml.v3"; "encoding/json")
func f(s string) {
    url.Parse(s)            // NOT ssti
    flag.Parse()            // NOT ssti
    var m map[string]string
    yaml.Unmarshal([]byte(s), &m)   // unmarshal class, NOT exec
    json.Unmarshal([]byte(s), &m)   // unmarshal class, NOT exec
}
'''

GO_SSTI = '''package main
import "text/template"
func render(s string) {
    t, _ := template.New("x").Parse(s)   // real ssti
    _ = t
}
'''


@pytest.mark.skipif(not ts.available("java"), reason="java grammar not installed")
def test_java_sink_precision():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "Widget.java", JAVA_FP)
        sinks = inventory(tmp, langs=["java"])
        # none of the false-positive forms should be flagged
        assert not any(s.sink_type == "os_command" for s in sinks), "string literal mis-flagged as os_command"
        assert not any(s.sink_type == "unsafe_deser" for s in sinks), "own readObject() def / import mis-flagged"
        assert not any(s.sink_type == "jndi" for s in sinks), "lookupMap / MethodHandles.lookup mis-flagged"


@pytest.mark.skipif(not ts.available("java"), reason="java grammar not installed")
def test_java_sink_real_still_detected():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "Danger.java", JAVA_REAL)
        sinks = inventory(tmp, langs=["java"])
        types = {s.sink_type for s in sinks}
        assert "os_command" in types and "unsafe_deser" in types and "jndi" in types


@pytest.mark.skipif(not ts.available("go"), reason="go grammar not installed")
def test_go_sink_precision():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "fp.go", GO_FP)
        sinks = inventory(tmp, langs=["go"])
        assert not any(s.sink_type == "ssti" for s in sinks), "url/flag.Parse mis-flagged as ssti"
        # yaml/json.Unmarshal must be reclassified out of the exec class
        assert not any(s.sink_type == "unsafe_deser" for s in sinks)
        assert any(s.sink_type == "unmarshal" for s in sinks), "Unmarshal should be low-sev unmarshal class"


@pytest.mark.skipif(not ts.available("go"), reason="go grammar not installed")
def test_go_ssti_real():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "t.go", GO_SSTI)
        sinks = inventory(tmp, langs=["go"])
        assert any(s.sink_type == "ssti" for s in sinks)


# ---------------------------------------------------------------------------
# Per-route auth model + custom-router / connector adapters
# ---------------------------------------------------------------------------
JAVA_AUTH = '''import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import javax.annotation.security.PermitAll;
public class AuthCtrl {
  @GetMapping("/secret") @PreAuthorize("hasRole('ADMIN')")
  public String secret() { return "s"; }         // auth-gated -> reachable_unauth == False
  @GetMapping("/open") @PermitAll
  public String open() { return "o"; }            // permit-all -> reachable_unauth == True
  @GetMapping("/unknown")
  public String unknown() { return "u"; }         // no signal -> reachable_unauth is None
}
'''

JAVA_COYOTE = '''package org.apache.coyote.http11;
public class Http11Processor {
  public void service(Object socketWrapper) { }
  void prepareRequest() { }
}
'''

GO_AUTH = '''package main
import "net/http"
func reg(r interface{ GET(string, ...interface{}) }) {
    r.GET("/admin", authMiddleware, adminHandler)   // middleware arg -> gated
    r.GET("/public", publicHandler)                 // no signal -> unknown
}
func setup(grpcServer interface{}, impl interface{}) {
    pb.RegisterFooServer(grpcServer, impl)   // gRPC service registration call
}
'''


@pytest.mark.skipif(not ts.available("java"), reason="java grammar not installed")
def test_java_auth_model():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "AuthCtrl.java", JAVA_AUTH)
        eps = {e.path: e for e in get_extractor("java").extract_entrypoints(tmp)}
        assert eps["/secret"].reachable_unauth is False
        assert eps["/open"].reachable_unauth is True
        assert eps["/unknown"].reachable_unauth is None


@pytest.mark.skipif(not ts.available("java"), reason="java grammar not installed")
def test_java_coyote_request_parser():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "Http11Processor.java", JAVA_COYOTE)
        eps = get_extractor("java").extract_entrypoints(tmp)
        assert any(e.kind == "request_parser" and e.reachable_unauth is True for e in eps)


@pytest.mark.skipif(not ts.available("go"), reason="go grammar not installed")
def test_go_auth_and_grpc():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "r.go", GO_AUTH)
        eps = get_extractor("go").extract_entrypoints(tmp)
        routes = {e.path: e for e in eps if e.kind == "http_route"}
        assert routes["/admin"].reachable_unauth is False  # middleware token detected
        assert routes["/public"].reachable_unauth is None
        assert any(e.kind == "grpc_service" and e.name == "RegisterFooServer" for e in eps)
