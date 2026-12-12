"""
Apache httpd mod_http2 exposure check (CVE-2026-137827 "h2oodwink", CWE-820, CVSS 9.8)

Apache HTTP Server 2.4.17 through 2.4.71 is affected, 2.4.72 fixes it. The
flaw is only exploitable when HTTP/2 is enabled AND the configuration does
reverse DNS lookups of the client (Require host, Allow/Deny from <hostname>,
HostnameLookups On/Double, UseCanonicalName DNS). That configuration
precondition is NOT visible from outside, so the module only reports the
externally visible preconditions: Apache, its version (if shown) and HTTP/2
(TLS ALPN h2 or a cleartext h2c upgrade).

Sends only harmless requests: one TLS handshake offering ALPN h2/http1.1,
GET / and GET of one random non-existing path per scheme (no redirects
followed) and one 'Upgrade: h2c' request on port 80. No attack traffic, no
concurrency.
"""

import logging
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

import requests
import urllib3

from yads.core.base import BaseScannerModule
from yads.modules.http_version_scanner import (UA, _clean_domain, _parse_headers, _request,
                                               parse_status_line, probe_alpn)

logger = logging.getLogger(__name__)

CVE = "CVE-2026-137827"
TIMEOUT = 8
MAX_BODY = 262_144
FIRST_AFFECTED = 17  # 2.4.17
FIXED = 72           # 2.4.72

REFERENCES = [
    "https://httpd.apache.org/security/vulnerabilities_24.html",
    "https://www.h2oodwink.com/",
    f"https://nvd.nist.gov/vuln/detail/{CVE}",
]

REMEDY = ("Upgrade Apache HTTP Server to 2.4.72 or later, or install the patched package of your "
          "distribution. Interim mitigations until the update: use 'Require ip' instead of "
          "'Require host' (and no Allow/Deny from host names), set 'HostnameLookups Off', do not use "
          "'UseCanonicalName DNS', or disable HTTP/2 with 'Protocols http/1.1'.")

_VERSION = re.compile(r"Apache/2\.4\.(\d+)", re.IGNORECASE)
_OTHER_BRANCH = re.compile(r"Apache/\d+\.\d+", re.IGNORECASE)
_DISTRO = re.compile(r"\((Red Hat|Rocky Linux|AlmaLinux|CentOS|Debian|Ubuntu|SUSE|openSUSE|Fedora)",
                     re.IGNORECASE)
# Apache-Coyote / Apache Tomcat is Tomcat, Apache-Traffic-Server is a separate proxy:
# none of them is httpd.
_NOT_HTTPD = re.compile(r"Apache-Coyote|Apache-Traffic-Server|Apache[ -]Tomcat", re.IGNORECASE)
_APACHE_WORD = re.compile(r"\bApache\b", re.IGNORECASE)
_ERROR_ADDRESS = re.compile(r"<address>\s*(Apache(?:/[\w.]+)?[^<]*?) Server at ", re.IGNORECASE)
_NOT_FOUND_TEXT = "The requested URL was not found on this server."


def detect(headers: Dict[str, str], body: str) -> Dict[str, Any]:
    """Apache httpd evidence and version from one response. Header names must be lower case.

    Returns {"apache": bool, "version": "2.4.N" or None,
             "minor": N for 2.4.N, -1 for another visible branch, None if hidden,
             "distro": str or None, "evidence": [...]}."""
    ev: List[str] = []
    banner = ""
    server = headers.get("server", "")
    if server and not _NOT_HTTPD.search(server) and _APACHE_WORD.search(server):
        ev.append(f"Server: {server}")
        banner = server
    body = body or ""
    m = _ERROR_ADDRESS.search(body)
    if m and not _NOT_HTTPD.search(m.group(1)):
        ev.append(f"Apache error page ({m.group(1).strip()})")
        banner = banner or m.group(1)
    elif _NOT_FOUND_TEXT in body and "<address>Apache" in body:
        ev.append("Apache error page")
    vm = _VERSION.search(banner)
    dm = _DISTRO.search(banner)
    minor: Optional[int] = int(vm.group(1)) if vm else None
    if minor is None and _OTHER_BRANCH.search(banner):
        minor = -1  # e.g. Apache/2.2.x: version visible, outside the 2.4 range
    return {"apache": bool(ev), "version": f"2.4.{vm.group(1)}" if vm else None,
            "minor": minor,
            "distro": dm.group(1) if dm else None, "evidence": ev}


def in_affected_range(minor: Optional[int]) -> bool:
    return minor is not None and FIRST_AFFECTED <= minor < FIXED


def build_findings(apache: bool, minor: Optional[int], h2: bool, h2c: bool,
                   evidence: List[str], distro: Optional[str] = None) -> List[Dict[str, Any]]:
    """Pure function: observations -> findings (empty list == nothing to report)."""
    if not apache:
        return []
    if minor is not None and not in_affected_range(minor):
        return []  # < 2.4.17 has no mod_http2 code path, >= 2.4.72 is fixed
    http2 = [p for p, on in (("h2 (TLS ALPN)", h2), ("h2c (cleartext upgrade)", h2c)) if on]
    seen = ", ".join(list(evidence) + [f"HTTP/2: {p}" for p in http2])
    precond = ("The second precondition, reverse DNS lookups of the client in the configuration "
               "(Require host, Allow/Deny from host names, HostnameLookups On/Double, "
               "UseCanonicalName DNS), cannot be checked from outside: verify it on the host. ")
    proxy = ("If HTTP/2 is terminated by a CDN, WAF or load balancer that talks HTTP/1.1 to "
             "Apache, this vector is not exploitable. ")
    backport = ("Distribution packages (Red Hat, Debian, Ubuntu, SUSE) may carry the fix as a "
                "backport without changing the version string; check the package changelog. ")
    if distro:
        backport = f"The Server header names a distribution ({distro}). " + backport
    version = f"2.4.{minor}" if minor is not None else None
    if http2 and version:
        sev = "medium"
        title = f"Apache httpd {version} with HTTP/2 - possibly affected by {CVE} (h2oodwink)"
        note = (f"Apache httpd {version} (affected range 2.4.17-2.4.71) answers with HTTP/2 "
                f"enabled. " + precond + proxy + backport + f"Evidence: {seen}.")
    elif http2:
        sev = "low"
        title = f"Apache httpd with HTTP/2, version hidden - check internally for {CVE} (h2oodwink)"
        note = ("Apache httpd answers with HTTP/2 enabled, but hides its version, so it cannot be "
                "told whether it is in the affected range 2.4.17-2.4.71. Check the version "
                "internally. " + precond + proxy + f"Evidence: {seen}.")
    elif version:
        sev = "low"
        title = f"Apache httpd {version} without visible HTTP/2 - update recommended ({CVE})"
        note = (f"Apache httpd {version} is in the affected range 2.4.17-2.4.71, but no HTTP/2 "
                "was seen from outside, so it is not exploitable via this vector from here. "
                "An update is still recommended: 2.4.72 fixes 13 more CVEs. " + backport
                + f"Evidence: {seen}.")
    else:
        return []  # Apache, no version, no HTTP/2: nothing actionable
    return [{"severity": sev, "title": title, "description": note, "cve": CVE,
             "evidence": evidence + [f"HTTP/2: {p}" for p in http2],
             "remediation": REMEDY, "references": REFERENCES}]


def _fetch(url: str) -> Optional[Tuple[Dict[str, str], str]]:
    """GET without following redirects -> (lower-case headers, body)."""
    try:
        # Scanner must reach hosts with broken certificates; nothing sensitive is sent.
        with requests.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT, verify=False,  # nosec B501
                          allow_redirects=False, stream=True) as r:
            body = r.raw.read(MAX_BODY, decode_content=True) or b""
            return {k.lower(): v for k, v in r.headers.items()}, body.decode("utf-8", "replace")
    except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as e:
        logger.debug("apache_h2oodwink_cve_check: %s failed: %s", url, e)
        return None


def _h2c_upgrade(host: str) -> bool:
    """One plain-HTTP request with 'Upgrade: h2c'; True if the server answers 101 h2c."""
    resp = _request(host, 80, "1.1", tls=False,
                    extra="Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n"
                          "HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n")
    if not resp:
        return False
    st = parse_status_line(resp)
    return bool(st and st["status"] == 101 and
                "h2c" in _parse_headers(resp).get("upgrade", "").lower())


class ApacheH2oodwinkCveCheck(BaseScannerModule):
    @property
    def module_name(self) -> str:
        return "apache_h2oodwink_cve_check"

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        host = _clean_domain(target)
        evidence: List[str] = []
        minor: Optional[int] = None
        distro: Optional[str] = None
        reachable = {"https": False, "http": False}
        for scheme in ("https", "http"):
            base = f"{scheme}://{host}/"
            for url in (base, base + f"yads-check-{uuid.uuid4().hex[:12]}"):
                resp = _fetch(url)
                if not resp:
                    if url == base:
                        break  # scheme not reachable, skip the random path
                    continue
                reachable[scheme] = True
                d = detect(*resp)
                evidence += [e for e in d["evidence"] if e not in evidence]
                if minor is None and d["minor"] is not None:
                    minor = d["minor"]
                distro = distro or d["distro"]
        h2 = probe_alpn(host, 443, ["h2", "http/1.1"]) == "h2" if reachable["https"] else False
        h2c = _h2c_upgrade(host) if reachable["http"] else False
        apache = bool(evidence)
        return {"domain": host, "reachable": any(reachable.values()), "apache": apache,
                "version": f"2.4.{minor}" if minor is not None and minor >= 0 else None,
                "distro": distro,
                "h2": h2, "h2c": h2c, "evidence": evidence,
                "findings": build_findings(apache, minor, h2, h2c, evidence, distro)}
