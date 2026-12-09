import json
from datetime import date
from pathlib import Path

import sarif_gate as g

FIX = Path(__file__).parent / "fixtures"
TODAY = date(2026, 12, 1)


def load(name):
    return g.load_results(json.loads((FIX / name).read_text()))


def test_severity_uses_security_severity_over_level():
    results = {r.rule: r for r in load("trivy.sarif")}
    assert results["CVE-2099-0001"].severity == "critical"
    assert results["CVE-2099-0002"].severity == "medium"


def test_severity_falls_back_to_sarif_level():
    results = {r.rule: r for r in load("semgrep.sarif")}
    assert results["dst.python.sql-string-building"].severity == "high"
    assert results["dst.python.flask-debug-enabled"].severity == "medium"


def test_threshold_blocks_at_and_above():
    results = load("semgrep.sarif") + load("trivy.sarif")
    blocking, _ = g.evaluate(results, [], "high")
    assert {r.rule for r in blocking} == {"dst.python.sql-string-building", "CVE-2099-0001"}
    blocking, _ = g.evaluate(results, [], "critical")
    assert {r.rule for r in blocking} == {"CVE-2099-0001"}
    blocking, _ = g.evaluate(results, [], "low")
    assert len(blocking) == 4


def test_active_exception_suppresses_matching_path_only():
    active, problems = g.load_exceptions((FIX / "exceptions.json").read_text(), TODAY)
    assert [e["rule"] for e in active] == ["dst.python.sql-string-building"]
    results = load("semgrep.sarif")
    blocking, excepted = g.evaluate(results, active, "low")
    assert [r.rule for r in excepted] == ["dst.python.sql-string-building"]
    assert [r.rule for r in blocking] == ["dst.python.flask-debug-enabled"]
    assert len(problems) == 2  # one expired, one missing fields


def test_exception_path_glob_must_match():
    ex = [
        {
            "rule": "dst.python.sql-string-building",
            "path": "other/*.py",
            "reason": "r",
            "expires": "2027-01-01",
        }
    ]
    blocking, excepted = g.evaluate(load("semgrep.sarif"), ex, "high")
    assert len(blocking) == 1 and excepted == []


def test_main_exit_codes(tmp_path, capsys):
    clean = str(FIX / "clean.sarif")
    assert g.main([clean, "--exceptions", str(tmp_path / "none.json")]) == 0
    assert g.main([str(FIX / "trivy.sarif"), "--exceptions", str(tmp_path / "none.json")]) == 1
    assert "CVE-2099-0001" in capsys.readouterr().out


def test_expired_exception_fails_even_with_clean_scan(capsys):
    code = g.main(
        [str(FIX / "clean.sarif"), "--exceptions", str(FIX / "exceptions.json"), "--today", "2026-12-01"]
    )
    assert code == 1
    assert "expired" in capsys.readouterr().out


def test_step_summary_written(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    g.main([str(FIX / "clean.sarif"), "--exceptions", str(tmp_path / "none.json")])
    assert "Security gate" in summary.read_text()


def test_tool_default_and_rule_level_overrides():
    sarif = json.loads((FIX / "semgrep.sarif").read_text())
    results = g.load_results(sarif, {"Semgrep OSS": "low"}, {"dst.python.flask-debug-enabled": "critical"})
    by_rule = {r.rule: r.severity for r in results}
    assert by_rule == {"dst.python.sql-string-building": "low", "dst.python.flask-debug-enabled": "critical"}


def test_security_severity_beats_tool_default_but_not_rule_level():
    sarif = json.loads((FIX / "trivy.sarif").read_text())
    by_rule = {r.rule: r.severity for r in g.load_results(sarif, {"Trivy": "low"})}
    assert by_rule["CVE-2099-0001"] == "critical"
    by_rule = {r.rule: r.severity for r in g.load_results(sarif, {"Trivy": "low"}, {"CVE-2099-0001": "low"})}
    assert by_rule["CVE-2099-0001"] == "low"


def test_parse_pairs_validates():
    assert g.parse_pairs(["A=high"]) == {"A": "high"}
    for bad in (["A"], ["A=urgent"]):
        try:
            g.parse_pairs(bad)
        except ValueError:
            continue
        raise AssertionError(bad)
