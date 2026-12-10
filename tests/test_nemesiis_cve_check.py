from yads.modules.nemesiis_cve_check import (
    build_findings, build_state, detect, parse_build,
)


def test_build_states():
    assert parse_build("Version:4.0.30319; ASP.NET Version:4.8.4795.0") == (4, 8, 4795, 0)
    assert build_state((4, 8, 4812, 0)) == "vulnerable"
    assert build_state((4, 8, 4813, 0)) == "fixed"
    assert build_state((4, 8, 9365, 0)) == "vulnerable"
    assert build_state((4, 8, 9366, 0)) == "fixed"
    assert build_state((4, 7, 4151, 0)) == "vulnerable"
    assert build_state((4, 7, 4152, 0)) == "fixed"
    assert build_state((2, 0, 50727, 8745)) == "vulnerable"
    assert build_state((2, 0, 50727, 9192)) == "unknown"
    assert build_state((4, 0, 30319, 0)) == "unknown"


def test_detect():
    d = detect({"server": "Microsoft-IIS/10.0", "x-aspnet-version": "4.0.30319"},
               ["ASP.NET_SessionId"], "")
    assert d["iis"] and len(d["evidence"]) == 2 and d["build"] is None


def test_severities():
    assert build_findings([], False, False, None) == []
    assert build_findings([], True, False, None)[0]["severity"] == "low"
    assert build_findings([], True, True, None)[0]["severity"] == "medium"
    assert build_findings(["x"], True, True, None)[0]["severity"] == "high"
    assert build_findings(["x"], True, True, (4, 8, 4795, 0))[0]["severity"] == "critical"
    assert build_findings(["x"], True, True, (4, 8, 4813, 0))[0]["severity"] == "info"
