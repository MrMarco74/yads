"""
IIS Forms Authentication exposure check (CVE-2026-105519, IIS path equivalence, CWE-41)

The flaw lets an attacker get past configuration-based access restrictions
of ASP.NET Forms Authentication on IIS. It is fixed by the out-of-band
Windows update of December 10, 2026; the IIS banner (IIS/10.0 for Server
2016-2025) does not reveal the patch level.

Sends only harmless GET requests (start page, one random non-existing .aspx
page, a few common login paths, each with at most one same-host redirect hop)
and NO path-equivalence or bypass input. IIS often hides its headers behind a
proxy or WAF, so the ASP.NET and IIS error pages count as IIS evidence too. The module
reports where IIS answers and where Forms Authentication is visible. A clean
result does NOT prove a server is patched: verify the update on the host.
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

CVE = "CVE-2026-105519"
TIMEOUT = 8
MAX_BODY = 262_144

_PASSWORD_INPUT = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password", re.IGNORECASE)
_FORM = re.compile(r"<form\b", re.IGNORECASE)
# Stock IIS error pages (custom error pages of other servers do not use these texts)
_IIS_ERROR = re.compile(r"40\d - File or directory not found\.|IIS (?:\d+\.\d+ )?Detailed Error"
                        r"|Internet Information Services \(IIS\)", re.IGNORECASE)

LOGIN_PATHS = ("login.aspx", "Account/Login.aspx", "Account/Login", "default.aspx")
MAX_REQUESTS_PER_SCHEME = 10

REMEDY = ("Install the out-of-band Windows update of December 10, 2026 (KB5143578-KB5143588, "
          "depending on the Windows version) and restart the server. If the server was reachable "
          "while unpatched and a compromise is suspected, rotate the ASP.NET machine keys. A clean "
          "result from this check does not prove the server is patched: the patch level is not "
          "visible remotely, verify the installed update on the host.")


def detect(headers: Dict[str, str], cookies: List[str], body: str, location: str) -> Dict[str, Any]:
    """Collect IIS/ASP.NET and Forms Authentication evidence from one response.

    Header names must be lower case.
    """
    iis_ev: List[str] = []
    forms_ev: List[str] = []
    server = headers.get("server", "")
    if "microsoft-iis" in server.lower():
        iis_ev.append(f"Server: {server}")
    if "asp.net" in headers.get("x-powered-by", "").lower():
        iis_ev.append("X-Powered-By: ASP.NET")
    if headers.get("x-aspnet-version"):
        iis_ev.append(f"X-AspNet-Version: {headers['x-aspnet-version']}")
    if "returnurl=" in (location or "").lower():
        path = urlsplit(location).path or location
        forms_ev.append(f"redirect to login with ReturnUrl ({path})")
    for name in cookies:
        upper = name.upper()
        if "ASPXAUTH" in upper or "ASPXFORMSAUTH" in upper:
            forms_ev.append(f"cookie {name}")
            iis_ev.append(f"ASP.NET auth cookie {name}")
    body = body or ""
    if "Server Error in '" in body and "Application" in body:
        iis_ev.append("ASP.NET error page")
    if _IIS_ERROR.search(body):
        iis_ev.append("IIS error page")
    if "__VIEWSTATE" in body and _FORM.search(body) and _PASSWORD_INPUT.search(body):
        forms_ev.append("WebForms login form (__VIEWSTATE + password field)")
        iis_ev.append("WebForms ViewState in page")
    # ASP.NET Core uses the same ReturnUrl convention but not System.Web Forms
    # Authentication, so it is not affected.
    core = any(n.startswith(".AspNetCore.") for n in cookies)
    return {"iis_evidence": iis_ev, "forms_evidence": forms_ev, "aspnet_core": core}


def build_findings(iis_evidence: List[str], forms_evidence: List[str]) -> List[Dict[str, Any]]:
    """Pure function: observations -> findings (empty list == nothing seen).

    IIS often hides its Server header behind a proxy or WAF. Forms Authentication
    markers (.ASPXAUTH cookie, ReturnUrl redirect, WebForms login) only exist in
    ASP.NET on IIS, so they count on their own."""
    if not iis_evidence and not forms_evidence:
        return []
    evidence = list(iis_evidence) + [e for e in forms_evidence if e not in iis_evidence]
    seen = ", ".join(evidence)
    if forms_evidence:
        sev = "high"
        title = f"IIS with ASP.NET Forms Authentication exposed, patch level unknown - {CVE}"
        note = ("ASP.NET Forms Authentication answers here (IIS implied, even when headers hide "
                "it), the precondition for the "
                "access-restriction bypass. The patch level cannot be seen from outside "
                f"(IIS/10.0 covers Server 2016-2025). Evidence: {seen}.")
    else:
        sev = "low"
        title = f"IIS reachable, Forms Authentication not visible - {CVE}"
        note = ("IIS answers, but the start page shows no Forms Authentication. Protected paths "
                "deeper in the application may still use it. Verify on the host. "
                f"Evidence: {seen}.")
    return [{"severity": sev, "title": title, "description": note,
             "cve": CVE, "evidence": evidence, "remediation": REMEDY}]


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
        logger.debug("iis_formsauth_cve_check: %s failed: %s", url, e)
        return None


def strong(forms_evidence: List[str]) -> bool:
    """Evidence that cannot come from ASP.NET Core (cookie or WebForms login)."""
    return any(not e.startswith("redirect to login with ReturnUrl") for e in forms_evidence)


class IisFormsAuthCveCheck(BaseScannerModule):
    @property
    def module_name(self) -> str:
        return "iis_formsauth_cve_check"

    def run_scan(self, target: str, target_id: Optional[int] = None) -> Dict[str, Any]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        host = _clean_domain(target)
        iis_ev: List[str] = []
        forms_ev: List[str] = []
        core = False
        reachable = False
        for base in (f"https://{host}/", f"http://{host}/"):
            probes = [base, base + f"yads-check-{uuid.uuid4().hex[:12]}.aspx"]
            probes += [base + p for p in LOGIN_PATHS]
            queue = [(u, True) for u in probes]
            sent = 0
            while queue and sent < MAX_REQUESTS_PER_SCHEME and not strong(forms_ev):
                url, may_follow = queue.pop(0)
                resp = _fetch(url)
                sent += 1
                if not resp:
                    if url == base:
                        break  # scheme not reachable, skip the other probes
                    continue
                reachable = True
                headers, cookies, body, location = resp
                d = detect(headers, cookies, body, location)
                iis_ev += [e for e in d["iis_evidence"] if e not in iis_ev]
                forms_ev += [e for e in d["forms_evidence"] if e not in forms_ev]
                core = core or d["aspnet_core"]
                nxt = urljoin(url, location) if location else ""
                if may_follow and nxt and urlsplit(nxt).hostname == host:
                    queue.insert(0, (nxt, False))  # one same-host hop
        if core:  # a ReturnUrl redirect alone is ASP.NET Core here, not Forms Auth
            forms_ev = [e for e in forms_ev if not e.startswith("redirect to login with ReturnUrl")]
        return {"domain": host, "reachable": reachable, "iis": bool(iis_ev), "aspnet_core": core,
                "forms_auth": bool(forms_ev), "evidence": iis_ev + forms_ev,
                "findings": build_findings(iis_ev, forms_ev)}
