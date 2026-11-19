from yads.modules.nginx_h2_cve_check import (
    build_findings, is_vulnerable_version, parse_nginx_version,
)


def test_version_ranges():
    assert is_vulnerable_version((1, 30, 6)) and is_vulnerable_version((1, 31, 8))
    assert is_vulnerable_version((1, 9, 5)) and not is_vulnerable_version((1, 9, 4))
    assert not is_vulnerable_version((1, 30, 7)) and not is_vulnerable_version((1, 31, 9))
    assert parse_nginx_version("nginx/1.24.0 (Ubuntu)") == (1, 24, 0)
    assert parse_nginx_version("Apache") is None


def test_clean_estate_zero_findings():
    assert build_findings(False, [], False, "nginx") == []


def test_h2_severities():
    assert build_findings(True, [], False, "nginx/1.24.0")[0]["severity"] == "critical"
    assert build_findings(True, [], False, "nginx/1.30.7")[0]["severity"] == "info"
    assert build_findings(True, [], False, "nginx")[0]["severity"] == "high"
    assert build_findings(True, [], False, "cloudflare")[0]["severity"] == "medium"


def test_h3_and_h2c():
    f = build_findings(False, ["h3"], True, "")
    assert {x["severity"] for x in f} == {"medium"} and len(f) == 2
