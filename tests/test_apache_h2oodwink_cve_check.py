import pytest

from yads.api.routers.security_findings import FINDING_MODULES, _extract_findings
from yads.core.module_registry import get_module
from yads.modules import apache_h2oodwink_cve_check as mod
from yads.modules.apache_h2oodwink_cve_check import build_findings, detect

APACHE_404 = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>404 Not Found"
              "</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this "
              "server.</p><hr><address>Apache/2.4.58 (Ubuntu) Server at www.example.com Port 443"
              "</address></body></html>")


def _minor(server):
    return detect({"server": server}, "")["minor"]


@pytest.mark.parametrize("minor,affected", [(16, False), (17, True), (71, True), (72, False)])
def test_version_boundaries(minor, affected):
    server = f"Apache/2.4.{minor}"
    d = detect({"server": server}, "")
    assert d["apache"] and d["minor"] == minor
    f = build_findings(True, minor, True, False, d["evidence"])
    assert bool(f) is affected
    if affected:
        assert f[0]["severity"] == "medium"
        assert f[0]["title"] == (f"Apache httpd 2.4.{minor} with HTTP/2 - possibly affected by "
                                 "CVE-2026-137827 (h2oodwink)")


@pytest.mark.parametrize("server", ["Apache-Coyote/1.1", "Apache-Traffic-Server/9.2.3",
                                    "ATS/9.2.3 Apache-Traffic-Server", "Apache Tomcat/9.0.85"])
def test_tomcat_and_traffic_server_are_not_apache(server):
    d = detect({"server": server}, "")
    assert d["apache"] is False and d["evidence"] == []
    assert build_findings(d["apache"], d["minor"], True, True, d["evidence"]) == []


@pytest.mark.parametrize("server", ["nginx/1.25.3", "Microsoft-IIS/10.0", "cloudflare"])
def test_no_finding_for_other_servers(server):
    d = detect({"server": server}, "<title>404 Not Found</title><center>nginx</center>")
    assert d["apache"] is False
    assert build_findings(d["apache"], d["minor"], True, True, d["evidence"]) == []


def test_error_page_detection_with_version_and_distro():
    d = detect({}, APACHE_404)
    assert d["apache"] and d["minor"] == 58 and d["distro"] == "Ubuntu"
    assert d["evidence"] == ["Apache error page (Apache/2.4.58 (Ubuntu))"]
    f = build_findings(True, d["minor"], False, True, d["evidence"], d["distro"])[0]
    assert f["severity"] == "medium" and "backport" in f["description"]
    assert "(Ubuntu)" in f["description"] and "h2c (cleartext upgrade)" in f["description"]


def test_error_page_without_version():
    body = ("<p>The requested URL was not found on this server.</p>"
            "<hr><address>Apache Server at www.example.com Port 80</address>")
    d = detect({"server": "Apache"}, body)
    assert d["apache"] and d["minor"] is None
    nf = detect({}, "<p>The requested URL was not found on this server.</p>")
    assert nf["apache"] is False  # text alone without Apache signature is not enough


def test_hidden_version_with_h2_is_low():
    f = build_findings(True, None, True, False, ["Server: Apache"])
    assert f[0]["severity"] == "low" and "version hidden" in f[0]["title"]
    assert build_findings(True, None, False, False, ["Server: Apache"]) == []


def test_affected_version_without_http2_is_low():
    f = build_findings(True, 41, False, False, ["Server: Apache/2.4.41"])[0]
    assert f["severity"] == "low" and "not exploitable via this vector" in f["description"]
    assert "13 more CVEs" in f["description"]


def test_other_branch_version_is_not_reported():
    assert _minor("Apache/2.2.34 (Unix)") == -1
    assert build_findings(True, -1, True, True, ["Server: Apache/2.2.34"]) == []


def test_medium_description_remediation_and_references():
    f = build_findings(True, 62, True, False, ["Server: Apache/2.4.62 (Red Hat Enterprise Linux)"],
                       "Red Hat")[0]
    desc = f["description"]
    assert "cannot be checked from outside" in desc and "reverse DNS" in desc
    assert "CDN, WAF or load balancer" in desc and "Red Hat" in desc
    assert "2.4.72" in f["remediation"] and "Require ip" in f["remediation"]
    assert "HostnameLookups Off" in f["remediation"] and "Protocols http/1.1" in f["remediation"]
    assert "https://httpd.apache.org/security/vulnerabilities_24.html" in f["references"]
    assert "https://www.h2oodwink.com/" in f["references"]
    assert any("nvd.nist.gov" in r and "CVE-2026-137827" in r for r in f["references"])


def test_run_scan_classifies_h2(monkeypatch):
    seen = []

    def fake_fetch(url):
        seen.append(url)
        if url.startswith("https://") and url.endswith("/"):
            return {"server": "Apache/2.4.65 (Debian)"}, "<html></html>"
        if url.startswith("https://"):
            return {"server": "Apache/2.4.65 (Debian)"}, APACHE_404
        return None  # port 80 closed

    monkeypatch.setattr(mod, "_fetch", fake_fetch)
    monkeypatch.setattr(mod, "probe_alpn", lambda h, p, offer: "h2")
    monkeypatch.setattr(mod, "_h2c_upgrade", lambda h: pytest.fail("h2c probed on closed port"))
    r = mod.ApacheH2oodwinkCveCheck.__new__(mod.ApacheH2oodwinkCveCheck).run_scan("https://www.example.com/x")
    assert r["apache"] and r["version"] == "2.4.65" and r["h2"] and not r["h2c"]
    assert [f["severity"] for f in r["findings"]] == ["medium"]
    assert len(seen) == 3 and any("yads-check-" in u for u in seen)  # 2 https + 1 failed http


def test_run_scan_h2c_on_plain_http(monkeypatch):
    def fake_fetch(url):
        return ({"server": "Apache/2.4.30"}, "") if url.startswith("http://") else None

    monkeypatch.setattr(mod, "_fetch", fake_fetch)
    monkeypatch.setattr(mod, "probe_alpn", lambda *a: pytest.fail("ALPN probed on closed port"))
    monkeypatch.setattr(mod, "_h2c_upgrade", lambda h: True)
    r = mod.ApacheH2oodwinkCveCheck.__new__(mod.ApacheH2oodwinkCveCheck).run_scan("www.example.com")
    assert r["h2c"] and r["findings"][0]["severity"] == "medium"


def test_h2c_upgrade_parses_101(monkeypatch):
    monkeypatch.setattr(mod, "_request", lambda *a, **k: (
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n"))
    assert mod._h2c_upgrade("www.example.com") is True
    monkeypatch.setattr(mod, "_request", lambda *a, **k: b"HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n")
    assert mod._h2c_upgrade("www.example.com") is False


def test_registered_and_extracted_as_finding_module():
    assert get_module("apache_h2oodwink_cve_check").extractor == "generic"
    assert "apache_h2oodwink_cve_check" in FINDING_MODULES
    data = {"findings": build_findings(True, 50, True, False, ["Server: Apache/2.4.50"])}
    out = _extract_findings("apache_h2oodwink_cve_check", data)
    assert out[0]["severity"] == "medium" and "CVE-2026-137827" in out[0]["issue"]
