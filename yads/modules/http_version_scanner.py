"""
HTTP Version Scanner

Detects which HTTP protocol versions a target accepts:
  - HTTP/2 over TLS (ALPN "h2")
  - HTTP/1.1 over TLS (ALPN "http/1.1" and a real request)
  - HTTP/1.0 acceptance on port 443 / 80
  - HTTP/2 cleartext upgrade (h2c, port 80)
  - HTTP/3 advertisement (Alt-Svc "h3" header; no QUIC handshake is attempted)

Uses plain sockets and the standard library ssl module only. The result tells
which protocol versions are reachable from the outside, i.e. what a load
balancer / WAF exposes — not what it speaks to the backend.
"""

import logging
import re
import socket
import ssl
from typing import Any, Dict, List, Optional

from yads.core.base import BaseScannerModule

logger = logging.getLogger(__name__)

TIMEOUT = 8
UA = "Mozilla/5.0 (compatible; YADS-Security-Scanner/1.0)"
_ALT_SVC_H3 = re.compile(r'\b(h3(?:-\d+)?|quic)\s*=\s*"([^"]*)"', re.IGNORECASE)


def _clean_domain(target: str) -> str:
    return (
        target.lower().strip()
        .removeprefix("https://").removeprefix("http://")
        .split("/")[0].split(":")[0]
    )


def parse_alt_svc(value: str) -> List[str]:
    """Return the HTTP/3 protocol ids advertised in an Alt-Svc header value."""
    if not value or value.strip().lower() == "clear":
        return []
    found: List[str] = []
    for proto, _auth in _ALT_SVC_H3.findall(value):
        proto = proto.lower()
        if proto not in found:
            found.append(proto)
    return found


def parse_status_line(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse 'HTTP/x.y NNN ...' from the start of a response."""
    m = re.match(rb"HTTP/(\d\.\d) (\d{3})", data[:32])
    if not m:
        return None
    return {"version": m.group(1).decode(), "status": int(m.group(2))}


def _parse_headers(data: bytes) -> Dict[str, str]:
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
    out: Dict[str, str] = {}
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def _tls_connect(host: str, port: int, alpn: List[str]):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we probe protocol support, not trust
    ctx.set_alpn_protocols(alpn)
    raw = socket.create_connection((host, port), timeout=TIMEOUT)
    try:
        return ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise


def probe_alpn(host: str, port: int, offer: List[str]) -> Optional[str]:
    """Offer ALPN protocols, return the one selected ('' if none), None on failure."""
    try:
        s = _tls_connect(host, port, offer)
    except (OSError, ssl.SSLError):
        return None
    try:
        return s.selected_alpn_protocol() or ""
    finally:
        s.close()


def _request(host: str, port: int, version: str, tls: bool,
             extra: str = "") -> Optional[bytes]:
    req = (f"GET / HTTP/{version}\r\nHost: {host}\r\nUser-Agent: {UA}\r\n"
           f"Accept: */*\r\n{extra}Connection: close\r\n\r\n").encode()
    try:
        s = _tls_connect(host, port, ["http/1.1"]) if tls else \
            socket.create_connection((host, port), timeout=TIMEOUT)
    except (OSError, ssl.SSLError):
        return None
    try:
        s.settimeout(TIMEOUT)
        s.sendall(req)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf or None
    except OSError:
        return None
    finally:
        s.close()


def build_findings(r: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Derive findings from probe results (pure function, no network)."""
    f: List[Dict[str, Any]] = []
    if not r["tls_reachable"] and not r["http_reachable"]:
        f.append({"severity": "info", "title": "No HTTP service reachable on ports 443/80",
                  "description": "Neither a TLS handshake on 443 nor an HTTP response on 80 succeeded."})
        return f
    versions = r["supported"]
    f.append({"severity": "info",
              "title": "Accepted HTTP versions: " + (", ".join(versions) or "none detected"),
              "description": "Protocol versions reachable from the scanner's vantage point. "
                             "This is the edge (load balancer / WAF / CDN), not necessarily the backend."})
    if "HTTP/2" in versions:
        f.append({"severity": "info", "title": "HTTP/2 is enabled (ALPN h2)",
                  "description": "The server negotiates HTTP/2 over TLS. This is the prerequisite for "
                                 "HTTP/2-specific flaws (e.g. flow-control or frame-handling bugs in the "
                                 "HTTP/2 module of the terminating server). If HTTP/2 is terminated at a "
                                 "WAF/load balancer, these flaws apply to that component, not the backend."})
    elif r["tls_reachable"]:
        f.append({"severity": "info", "title": "HTTP/2 is not offered",
                  "description": "ALPN negotiation did not select h2; the edge speaks HTTP/1.x only."})
    if r["h2c_upgrade"]:
        f.append({"severity": "medium", "title": "HTTP/2 cleartext upgrade (h2c) accepted on port 80",
                  "description": "The server answers an 'Upgrade: h2c' request with 101. h2c upgrades can "
                                 "be abused to bypass proxy-level access controls and enlarge the HTTP/2 "
                                 "attack surface on an unencrypted port. Disable h2c unless required."})
    if r["http3_advertised"]:
        f.append({"severity": "info",
                  "title": "HTTP/3 advertised via Alt-Svc: " + ", ".join(r["http3_advertised"]),
                  "description": "Alt-Svc announces HTTP/3 (QUIC, UDP). A QUIC handshake was not attempted; "
                                 "verify UDP/443 reachability separately."})
    if r["http10_accepted"]:
        f.append({"severity": "low", "title": "HTTP/1.0 requests are accepted",
                  "description": "The server answers HTTP/1.0 requests. Usually harmless, but legacy "
                                 "clients and request-smuggling tests often rely on it."})
    return f


class HttpVersionScanner(BaseScannerModule):
    @property
    def module_name(self) -> str:
        return "http_version_scanner"

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        host = _clean_domain(target)
        r: Dict[str, Any] = {
            "domain": host, "tls_reachable": False, "http_reachable": False,
            "alpn_selected": None, "h2_only_accepted": False, "http11": False,
            "http10_accepted": False, "h2c_upgrade": False,
            "http3_advertised": [], "supported": [], "findings": [],
        }

        sel = probe_alpn(host, 443, ["h2", "http/1.1"])
        if sel is not None:
            r["tls_reachable"] = True
            r["alpn_selected"] = sel or "none"
            if probe_alpn(host, 443, ["h2"]) == "h2":
                r["h2_only_accepted"] = True
            resp = _request(host, 443, "1.1", tls=True)
            if resp:
                st = parse_status_line(resp)
                if st:
                    r["http11"] = True
                    h = _parse_headers(resp)
                    r["http3_advertised"] = parse_alt_svc(h.get("alt-svc", ""))
            resp10 = _request(host, 443, "1.0", tls=True)
            if resp10 and parse_status_line(resp10):
                r["http10_accepted"] = True

        resp80 = _request(host, 80, "1.1", tls=False,
                          extra="Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
                                "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n")
        if resp80:
            r["http_reachable"] = True
            st = parse_status_line(resp80)
            if st and st["status"] == 101 and \
                    "h2c" in _parse_headers(resp80).get("upgrade", "").lower():
                r["h2c_upgrade"] = True
            if not r["http10_accepted"]:
                r10 = _request(host, 80, "1.0", tls=False)
                if r10 and parse_status_line(r10):
                    r["http10_accepted"] = True

        sup: List[str] = []
        if r["alpn_selected"] == "h2" or r["h2_only_accepted"]:
            sup.append("HTTP/2")
        if r["http11"]:
            sup.append("HTTP/1.1")
        if r["http10_accepted"]:
            sup.append("HTTP/1.0")
        if r["http3_advertised"]:
            sup.append("HTTP/3 (Alt-Svc)")
        if r["h2c_upgrade"]:
            sup.append("h2c")
        r["supported"] = sup
        r["findings"] = build_findings(r)
        return r
