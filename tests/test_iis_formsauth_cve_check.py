from yads.api.routers.security_findings import FINDING_MODULES, _extract_findings
from yads.core.module_registry import get_module
from yads.modules import iis_formsauth_cve_check as mod
from yads.modules.iis_formsauth_cve_check import build_findings, detect

IIS = {"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"}
LOGIN = ('<form method="post" action="./Login.aspx"><input type="hidden" name="__VIEWSTATE" '
         'id="__VIEWSTATE" value="x" /><input name="pw" type="password" /></form>')


def test_detect_redirect_with_return_url():
    d = detect(IIS, [], "", "/Account/Login.aspx?ReturnUrl=%2fadmin")
    assert d["iis_evidence"] == ["Server: Microsoft-IIS/10.0", "X-Powered-By: ASP.NET"]
    assert d["forms_evidence"] == ["redirect to login with ReturnUrl (/Account/Login.aspx)"]


def test_detect_cookie_and_login_form():
    d = detect({}, [".ASPXAUTH", "ASP.NET_SessionId"], LOGIN, "")
    assert "cookie .ASPXAUTH" in d["forms_evidence"]
    assert any("WebForms login form" in e for e in d["forms_evidence"])
    assert d["iis_evidence"]  # the auth cookie / ViewState imply ASP.NET


def test_detect_plain_page_and_viewstate_without_password():
    assert detect({"server": "nginx"}, [], "<html></html>", "/home") == {
        "iis_evidence": [], "forms_evidence": []}
    d = detect(IIS, [], '<form><input id="__VIEWSTATE" /></form>', "")
    assert d["forms_evidence"] == []


def test_severities():
    # IIS hidden behind a proxy: forms-auth markers alone are enough
    f = build_findings([], ["redirect to login with ReturnUrl (/x)"])
    assert f[0]["severity"] == "high"
    assert build_findings([], []) == []
    low = build_findings(["Server: Microsoft-IIS/10.0"], [])
    assert low[0]["severity"] == "low"
    high = build_findings(["Server: Microsoft-IIS/10.0"], ["cookie .ASPXAUTH"])[0]
    assert high["severity"] == "high"
    assert high["title"] == ("IIS with ASP.NET Forms Authentication exposed, patch level "
                             "unknown - CVE-2026-105519")
    assert high["evidence"] == ["Server: Microsoft-IIS/10.0", "cookie .ASPXAUTH"]
    assert "KB5143578" in high["remediation"] and "machine keys" in high["remediation"]
    assert "does not prove" in high["remediation"]


def test_run_scan_follows_one_same_host_hop(monkeypatch):
    calls = []
    responses = {
        "https://www.example.com/": (IIS, [], "", "/Login.aspx?ReturnUrl=%2f"),
        "https://www.example.com/Login.aspx?ReturnUrl=%2f": (IIS, [], LOGIN, "https://evil.example.org/"),
    }

    def fake_fetch(url):
        calls.append(url)
        return responses.get(url)

    monkeypatch.setattr(mod, "_fetch", fake_fetch)
    res = mod.IisFormsAuthCveCheck.__new__(mod.IisFormsAuthCveCheck).run_scan("https://www.example.com/x")
    assert calls == ["https://www.example.com/", "https://www.example.com/Login.aspx?ReturnUrl=%2f",
                     "http://www.example.com/"]
    assert res["iis"] and res["forms_auth"]
    assert [f["severity"] for f in res["findings"]] == ["high"]


def test_registered_and_extracted_as_finding_module():
    assert get_module("iis_formsauth_cve_check").extractor == "generic"
    assert "iis_formsauth_cve_check" in FINDING_MODULES
    data = {"findings": build_findings(["Server: Microsoft-IIS/10.0"], ["cookie .ASPXAUTH"])}
    out = _extract_findings("iis_formsauth_cve_check", data)
    assert out[0]["severity"] == "high" and "CVE-2026-105519" in out[0]["issue"]
    for name in ("nemesiis_cve_check", "ecdsa_p256_check"):
        assert name in FINDING_MODULES
        assert _extract_findings(name, {"findings": [{"severity": "high", "title": "t"}]})
