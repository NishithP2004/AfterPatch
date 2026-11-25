"""Exploit-likelihood prioritization (EPSS + CISA-KEV) and a HexBrain open-data corpus arm.

All network calls are best-effort and degrade to empty when offline. OPEN endpoints only:
  - EPSS:     GET https://api.first.org/data/v1/epss?cve=...        (public, no key)
  - CISA KEV: GET .../known_exploited_vulnerabilities.json          (public, no key)
  - HexBrain: GET https://hexbrainai.com/report/<id>.json           (open data, no key)
              GET https://hexbrainai.com/class/<slug>               (open data, no key)

No API-key-gated HexBrain tool endpoints (/api/v1/*, /api/mcp) are ever called. If the user
later provides a key, a keyed arm can be added separately.
"""
from __future__ import annotations
import json
import os
import re
import time
import urllib.parse
import urllib.request
import urllib.error

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
HEXBRAIN = "https://hexbrainai.com"

CACHE_DIR = os.environ.get("PINTEL_CACHE", "/tmp/pintel-intel-cache")
_UA = {"User-Agent": "patch-intel/intel (research; static analysis)"}

# our sink classes -> HexBrain weakness-class slug
SINK_TO_HBCLASS = {
    "os_command": "rce", "code_eval": "rce", "unsafe_deser": "rce", "ssti": "rce",
    "mem_unsafe": "mem", "unsafe_ptr": "mem", "format_str": "mem", "use_after_free": "mem",
    "ssrf_http": "ssrf", "sql_raw": "sqli", "path_trav": "trav", "jndi": "inj",
    "reflection": "rce",
}
HB_CLASSES = {"rce", "mem", "inj", "trav", "ssrf", "sqli", "xss", "auth", "csrf",
              "idor", "acl", "crypto", "dos", "logic", "redir", "info", "conf", "other"}

CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def _get(url: str, timeout: int = 20) -> bytes | None:
    try:
        req = urllib.request.Request(url, headers=_UA)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def _get_json(url: str, timeout: int = 20):
    raw = _get(url, timeout)
    if raw is None:
        return None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except json.JSONDecodeError:
        return None


# --------------------------------------------------------------------------- EPSS
def fetch_epss(cves: list[str], timeout: int = 20, chunk: int = 80) -> dict[str, dict]:
    """{CVE: {"epss": float, "percentile": float}} for the CVEs EPSS knows."""
    out: dict[str, dict] = {}
    uniq = sorted({c.upper() for c in cves if CVE_RE.fullmatch(c.strip())})
    for i in range(0, len(uniq), chunk):
        batch = uniq[i:i + chunk]
        url = EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(batch)})
        data = _get_json(url, timeout)
        if not data or "data" not in data:
            continue
        for row in data["data"]:
            try:
                out[row["cve"].upper()] = {
                    "epss": float(row.get("epss", 0) or 0),
                    "percentile": float(row.get("percentile", 0) or 0),
                }
            except (TypeError, ValueError):
                continue
    return out


# --------------------------------------------------------------------------- KEV
def fetch_kev(timeout: int = 30, ttl_hours: int = 24) -> set[str]:
    """Set of CVE IDs on the CISA Known-Exploited-Vulnerabilities catalog (disk-cached)."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    cache = os.path.join(CACHE_DIR, "kev.json")
    if os.path.exists(cache) and (time.time() - os.path.getmtime(cache)) < ttl_hours * 3600:
        try:
            return set(json.load(open(cache)))
        except (OSError, json.JSONDecodeError):
            pass
    data = _get_json(KEV_URL, timeout)
    if not data or "vulnerabilities" not in data:
        # fall back to stale cache if present
        if os.path.exists(cache):
            try:
                return set(json.load(open(cache)))
            except (OSError, json.JSONDecodeError):
                return set()
        return set()
    ids = sorted({v.get("cveID", "").upper() for v in data["vulnerabilities"] if v.get("cveID")})
    try:
        json.dump(ids, open(cache, "w"))
    except OSError:
        pass
    return set(ids)


# --------------------------------------------------------------------------- fuse
def enrich_cves(cves: list[str], use_network: bool = True) -> dict[str, dict]:
    """Per-CVE {epss, percentile, kev, priority(0-100)}.

    priority = 100*epss blended with a KEV override (KEV => at least 85), so a
    known-exploited CVE always ranks above a merely-high-EPSS one.
    """
    cves = [c.upper() for c in cves if CVE_RE.fullmatch(c.strip())]
    if not cves:
        return {}
    epss = fetch_epss(cves) if use_network else {}
    kev = fetch_kev() if use_network else set()
    out: dict[str, dict] = {}
    for c in cves:
        e = epss.get(c, {})
        in_kev = c in kev
        base = 100.0 * e.get("epss", 0.0)
        pri = max(base, 85.0) if in_kev else base
        out[c] = {
            "epss": e.get("epss"),
            "percentile": e.get("percentile"),
            "kev": in_kev,
            "priority": round(pri, 2),
        }
    return out


def priority_of(info: dict) -> float:
    return float(info.get("priority", 0.0)) if info else 0.0


# ----------------------------------------------------------------- HexBrain arm
def _hb_class_for_sink(sink_type: str) -> str | None:
    return SINK_TO_HBCLASS.get(sink_type)


def discover_report_ids(slug: str, timeout: int = 20, limit: int = 40) -> list[int]:
    if slug not in HB_CLASSES:
        return []
    raw = _get(f"{HEXBRAIN}/class/{slug}", timeout)
    if raw is None:
        return []
    ids = re.findall(rb"/report/(\d+)", raw)
    seen, out = set(), []
    for b in ids:
        n = int(b)
        if n not in seen:
            seen.add(n); out.append(n)
        if len(out) >= limit:
            break
    return out


def fetch_report(report_id: int, timeout: int = 20) -> dict | None:
    return _get_json(f"{HEXBRAIN}/report/{report_id}.json", timeout)


def from_hexbrain(vuln_class: str | None = None, report_ids: list[int] | None = None,
                  limit: int = 8, use_network: bool = True) -> list[dict]:
    """Corpus arm: discovery narratives for a weakness class, same CorpusEntry shape as
    corpus.py (source/ident/title/url) plus a `narrative` payload. Degrades to [] offline.

    Call with a sink/weakness class name (our sink_type or a HexBrain slug) OR explicit
    report ids. Keep it offline-safe: any failure yields an empty list.
    """
    if not use_network:
        return []
    ids = list(report_ids or [])
    if not ids and vuln_class:
        slug = vuln_class if vuln_class in HB_CLASSES else _hb_class_for_sink(vuln_class)
        if slug:
            ids = discover_report_ids(slug, limit=limit)
    out: list[dict] = []
    for rid in ids[:limit]:
        rep = fetch_report(rid)
        if not rep:
            continue
        out.append({
            "source": "hexbrain",
            "ident": str(rep.get("id", rid)),
            "title": rep.get("title", "")[:200],
            "url": rep.get("url", f"{HEXBRAIN}/report/{rid}"),
            "narrative": {
                "program": rep.get("program"),
                "weakness": rep.get("weakness"),
                "vuln_class": rep.get("vuln_class"),
                "severity": rep.get("severity"),
                "bounty_usd": rep.get("bounty_usd"),
                "cve_ids": rep.get("cve_ids", []),
                "source_url": rep.get("source"),
                "summary": (rep.get("summary") or "")[:600],
            },
        })
    return out
