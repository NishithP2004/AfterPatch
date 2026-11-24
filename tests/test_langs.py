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
