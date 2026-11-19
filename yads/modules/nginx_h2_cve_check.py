"""
nginx HTTP/2 / HTTP/3 CVE Check (CVE-2026-123007, CVE-2026-123633, CVE-2026-121810)

Targeted exposure check for the November 2026 nginx advisories (F5 K000163928 /
K000163926, fixed in nginx 1.30.7 and 1.31.9). Expected result on a clean estate:
ZERO findings.

A target is reported when the edge it exposes still offers the vulnerable
surface:
  - HTTP/2 negotiated via ALPN        (prerequisite of CVE-2026-123007 / -123633)
  - HTTP/3 advertised via Alt-Svc      (prerequisite of CVE-2026-121810)
  - h2c upgrade accepted on port 80    (HTTP/2 in cleartext)
Severity is raised when the Server header names an nginx version in the
vulnerable range (1.9.5 - 1.30.6 and 1.31.0 - 1.31.8). Hosts that hide their
version are reported as "unverified" - the check can only see the edge
(load balancer / WAF / CDN), never the backend.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple

from yads.core.base import BaseScannerModule
from yads.modules.http_version_scanner import (
    _clean_domain, _parse_headers, _request, parse_alt_svc, parse_status_line, probe_alpn,
)

logger = logging.getLogger(__name__)

CVES = "CVE-2026-123007 / CVE-2026-123633"
_NGINX = re.compile(r"nginx/(\d+)\.(\d+)\.(\d+)", re.IGNORECASE)


def parse_nginx_version(server_header: str) -> Optional[Tuple[int, int, int]]:
    m = _NGINX.search(server_header or "")
    return tuple(int(x) for x in m.groups()) if m else None


def is_vulnerable_version(v: Tuple[int, int, int]) -> bool:
    """True for nginx open source versions below the fixed releases."""
    if (1, 9, 5) <= v < (1, 30, 7):
        return True
    return (1, 31, 0) <= v < (1, 31, 9)


def build_findings(h2: bool, h3: List[str], h2c: bool,
                   server: str) -> List[Dict[str, Any]]:
    """Pure function: probe results -> findings (empty list == clean)."""
    f: List[Dict[str, Any]] = []
    ver = parse_nginx_version(server)
    is_nginx = "nginx" in (server or "").lower()
    vuln = bool(ver and is_vulnerable_version(ver))
    if h2:
        if vuln:
            sev, note = "critical", f"Server header reports nginx/{'.'.join(map(str, ver))}, below the fixed 1.30.7 / 1.31.9."
        elif ver:
            sev, note = "info", f"Server header reports nginx/{'.'.join(map(str, ver))}, which is at or above the fixed release."
        elif is_nginx:
            sev, note = "high", "Server header names nginx without a version; patch level cannot be verified from outside."
        else:
            sev, note = "medium", ("No nginx evidence at the edge (header: "
                                   f"{server or 'none'}); the backend may still run nginx behind this component.")
        f.append({"severity": sev,
                  "title": f"HTTP/2 offered - prerequisite of {CVES}",
                  "description": note + " Remediate by upgrading to nginx 1.30.7 / 1.31.9 (NGINX Plus 37.0.8.1 / "
                                "37.3.0.1) and restarting, or disable HTTP/2 on the listener as a stopgap."})
    if h3:
        f.append({"severity": "high" if (vuln or (is_nginx and not ver)) else "medium",
                  "title": "HTTP/3 (QUIC) advertised - prerequisite of CVE-2026-121810",
                  "description": "Alt-Svc announces " + ", ".join(h3) + ". Remove the QUIC listener or patch "
                                 "nginx to 1.30.7 / 1.31.9."})
    if h2c:
        f.append({"severity": "medium",
                  "title": "HTTP/2 cleartext (h2c) accepted on port 80",
                  "description": "The HTTP/2 module is reachable without TLS. Disable h2c or patch."})
    return f


class NginxH2CveCheck(BaseScannerModule):
    @property
    def module_name(self) -> str:
        return "nginx_h2_cve_check"

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        host = _clean_domain(target)
        r: Dict[str, Any] = {"domain": host, "h2": False, "h3_advertised": [],
                             "h2c": False, "server": "", "findings": []}
        if probe_alpn(host, 443, ["h2", "http/1.1"]) == "h2":
            r["h2"] = True
        resp = _request(host, 443, "1.1", tls=True)
        if resp and parse_status_line(resp):
            h = _parse_headers(resp)
            r["server"] = h.get("server", "")
            r["h3_advertised"] = parse_alt_svc(h.get("alt-svc", ""))
        resp80 = _request(host, 80, "1.1", tls=False,
                          extra="Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
                                "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n")
        if resp80:
            st = parse_status_line(resp80)
            h80 = _parse_headers(resp80)
            r["h2c"] = bool(st and st["status"] == 101 and "h2c" in h80.get("upgrade", "").lower())
            r["server"] = r["server"] or h80.get("server", "")
        r["findings"] = build_findings(r["h2"], r["h3_advertised"], r["h2c"], r["server"])
        return r
