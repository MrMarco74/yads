"""
NemesIIS exposure check (CVE-2026-142748, ASP.NET on .NET Framework / IIS)

Sends only harmless GET requests (the start page and a random, non-existing
.aspx page) and NO exploit input. No published safe probe can tell a patched
server from an unpatched one, so this module reports where classic ASP.NET is
reachable. A patch level is only judged when the server itself discloses a
build number on its error page (customErrors off), and even then a pending
restart cannot be seen. A clean result does NOT prove a server is patched:
verify on the host (scripts/check_nemesiis.ps1).
"""

import logging
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import requests
import urllib3

from yads.core.base import BaseScannerModule
from yads.modules.http_version_scanner import UA, _clean_domain

logger = logging.getLogger(__name__)

CVE = "CVE-2026-142748"
TIMEOUT = 8
MAX_BODY = 262_144

_BUILD = re.compile(r"ASP\.NET Version:\s*(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)

REMEDY = (" Remediate with the December 8, 2026 .NET Framework security update (a separate package "
          "from the Windows cumulative update), restart, then rotate the ASP.NET machine keys if the "
          "server was reachable while unpatched.")


def parse_build(body: str) -> Optional[Tuple[int, int, int, int]]:
    """Framework build from the ASP.NET error page footer, if disclosed."""
    m = _BUILD.search(body or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None


def build_state(v: Optional[Tuple[int, int, int, int]]) -> str:
    """'vulnerable', 'fixed' or 'unknown' for a disclosed build."""
    if not v:
        return "unknown"
    major, minor, build, rev = v
    if major == 2:  # .NET 3.5; the fixed revision depends on the Windows build
        return "vulnerable" if rev < 8990 else "unknown"
    if major != 4 or minor < 6:  # 4.0.30319 is only the CLR version
        return "unknown"
    if minor < 8:
        return "fixed" if (minor, build) >= (7, 4152) else "vulnerable"
    fixed = 9366 if build >= 9000 else 4813
    return "fixed" if build >= fixed else "vulnerable"


def detect(headers: Dict[str, str], cookies: List[str], body: str) -> Dict[str, Any]:
    """Collect ASP.NET evidence from one response (header names lower case)."""
    ev: List[str] = []
    if headers.get("x-aspnet-version"):
        ev.append(f"X-AspNet-Version: {headers['x-aspnet-version']}")
    if headers.get("x-aspnetmvc-version"):
        ev.append("X-AspNetMvc-Version header")
    for name in cookies:
        if name == "ASP.NET_SessionId" or name.startswith(".ASPXAUTH"):
            ev.append(f"cookie {name}")
    if "__VIEWSTATEGENERATOR" in body or 'id="__VIEWSTATE"' in body:
        ev.append("WebForms ViewState in page")
    if "Server Error in '" in body and "ASP.NET" in body:
        ev.append("ASP.NET error page")
    return {
        "evidence": ev,
        "iis": "microsoft-iis" in headers.get("server", "").lower(),
        "powered_by_aspnet": "asp.net" in headers.get("x-powered-by", "").lower(),
        "build": parse_build(body),
    }


def build_findings(evidence: List[str], iis: bool, powered_by_aspnet: bool,
                   build: Optional[Tuple[int, int, int, int]]) -> List[Dict[str, Any]]:
    """Pure function: observations -> findings (empty list == no IIS/ASP.NET seen)."""
    state = build_state(build)
    seen = ", ".join(evidence) or "none"
    ver = ".".join(map(str, build)) if build else ""
    if state == "vulnerable":
        sev, title = "critical", f"Outdated ASP.NET build {ver} - {CVE} (NemesIIS)"
        note = f"The error page discloses build {ver}, below the fixed release. Evidence: {seen}."
    elif state == "fixed":
        sev, title = "info", f"ASP.NET build {ver} at fixed level - {CVE}"
        note = ("The disclosed build is patched. A pending restart cannot be seen from outside. "
                f"Evidence: {seen}.")
    elif evidence:
        sev, title = "high", f"ASP.NET (.NET Framework) exposed, patch level unknown - {CVE}"
        note = f"Classic ASP.NET answers here. Verify the patch on the host. Evidence: {seen}."
    elif powered_by_aspnet:
        sev, title = "medium", f"IIS announces ASP.NET, framework unconfirmed - {CVE}"
        note = ("X-Powered-By names ASP.NET. This may also be ASP.NET Core (not affected). "
                "Verify on the host.")
    elif iis:
        sev, title = "low", f"IIS reachable, no ASP.NET evidence - {CVE}"
        note = ("Headers can be suppressed and a default IIS with ASP.NET enabled is affected. "
                "Verify on the host.")
    else:
        return []
    return [{"severity": sev, "title": title,
             "description": note + ("" if state == "fixed" else REMEDY)}]


def _fetch(url: str) -> Optional[Tuple[Dict[str, str], List[str], str, str]]:
    """GET without following redirects -> (headers, cookie names, body, location)."""
    try:
        # Scanner must reach hosts with broken certificates; nothing sensitive is sent.
        with requests.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT, verify=False,  # nosec B501
                          allow_redirects=False, stream=True) as r:
            body = r.raw.read(MAX_BODY, decode_content=True) or b""
            return ({k.lower(): v for k, v in r.headers.items()}, [c.name for c in r.cookies],
                    body.decode("utf-8", "replace"), r.headers.get("location", ""))
    except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as e:
        logger.debug("nemesiis_cve_check: %s failed: %s", url, e)
        return None


class NemesIisCveCheck(BaseScannerModule):
    @property
    def module_name(self) -> str:
        return "nemesiis_cve_check"

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        host = _clean_domain(target)
        evidence: List[str] = []
        iis = powered = reachable = False
        build = None
        for base in (f"https://{host}/", f"http://{host}/"):
            urls = [base, base + f"yads-check-{uuid.uuid4().hex[:12]}.aspx"]
            for i, url in enumerate(urls):  # grows by at most one same-host redirect
                resp = _fetch(url)
                if not resp:
                    continue
                reachable = True
                headers, cookies, body, location = resp
                d = detect(headers, cookies, body)
                evidence += [e for e in d["evidence"] if e not in evidence]
                iis = iis or d["iis"]
                powered = powered or d["powered_by_aspnet"]
                build = build or d["build"]
                nxt = urljoin(url, location) if location else ""
                if i == 0 and nxt and urlsplit(nxt).hostname == host:
                    urls.append(nxt)
        return {"domain": host, "reachable": reachable, "iis": iis, "evidence": evidence,
                "build": ".".join(map(str, build)) if build else "",
                "findings": build_findings(evidence, iis, powered, build)}
