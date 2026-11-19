from yads.modules.http_version_scanner import (
    build_findings, parse_alt_svc, parse_status_line, _clean_domain,
)


def _base(**kw):
    r = {"tls_reachable": True, "http_reachable": True, "supported": [],
         "h2c_upgrade": False, "http3_advertised": [], "http10_accepted": False}
    r.update(kw)
    return r


def test_alt_svc():
    assert parse_alt_svc('h3=":443"; ma=86400, h3-29=":443"') == ["h3", "h3-29"]
    assert parse_alt_svc("clear") == []
    assert parse_alt_svc("") == []


def test_status_line():
    assert parse_status_line(b"HTTP/1.1 101 Switching") == {"version": "1.1", "status": 101}
    assert parse_status_line(b"garbage") is None


def test_clean_domain():
    assert _clean_domain("https://Example.com:8443/x") == "example.com"


def test_h2_finding_and_h2c_medium():
    f = build_findings(_base(supported=["HTTP/2", "HTTP/1.1"], h2c_upgrade=True))
    titles = [x["title"] for x in f]
    assert any("HTTP/2 is enabled" in t for t in titles)
    assert [x for x in f if x["severity"] == "medium" and "h2c" in x["title"]]


def test_http1_only_and_unreachable():
    f = build_findings(_base(supported=["HTTP/1.1"]))
    assert any("not offered" in x["title"] for x in f)
    f = build_findings(_base(tls_reachable=False, http_reachable=False))
    assert len(f) == 1 and "No HTTP service" in f[0]["title"]
