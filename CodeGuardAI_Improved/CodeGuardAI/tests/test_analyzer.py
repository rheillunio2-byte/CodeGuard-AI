"""Public analyzer API: original behaviour plus new guarantees."""
import pathlib

import pytest

from analyzer import MAX_CODE_CHARS, analyze_code
from codeguard.scanner import ScanOptions, scan_sources

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


# ---- the three original tests, unchanged in spirit ---------------------------
def test_detects_eval():
    result = analyze_code("result = eval(user_input)", False, False)
    assert any(item["rule"] == "CG001" for item in result["findings"])


def test_empty_code():
    assert analyze_code("", False, False)["findings"] == []


def test_detects_hardcoded_secret():
    result = analyze_code('api_key = "abcde123456"', False, False)
    assert any(item["rule"] == "CG030" for item in result["findings"])


# ---- input validation --------------------------------------------------------
def test_whitespace_only_input_is_empty():
    result = analyze_code("   \n\t\n", False, False)
    assert result["findings"] == [] and result["tools_run"] == []


def test_non_text_input_is_rejected():
    with pytest.raises(TypeError):
        analyze_code(b"eval(x)")
    with pytest.raises(TypeError):
        analyze_code(None)


def test_oversized_input_is_rejected():
    with pytest.raises(ValueError, match="too large"):
        analyze_code("x = 1\n" * (MAX_CODE_CHARS // 4))


def test_invalid_python_is_reported_not_raised():
    result = analyze_code("def (:\n", False, False)
    assert result["findings"][0]["rule_id"] == "CG000"


# ---- fixtures ---------------------------------------------------------------
@pytest.fixture(scope="module")
def vulnerable():
    return scan_sources({"vulnerable_app.py": (FIXTURES / "vulnerable_app.py").read_text()}, options=ScanOptions(bandit=False, ruff=False))


def test_vulnerable_fixture_reports_expected_rules_on_expected_lines(vulnerable):
    got = {(f.rule_id, f.line) for f in vulnerable.findings}
    expected = {("CG030", 17), ("CG031", 18), ("CG001", 22), ("CG010", 27), ("CG011", 28), ("CG020", 34), ("CG040", 39), ("CG041", 43),
                ("CG061", 47), ("CG060", 51), ("CG050", 55), ("CG051", 59), ("CG063", 64), ("CG073", 68), ("CG070", 75), ("CG072", 83)}
    assert expected <= got, expected - got


def test_vulnerable_fixture_has_a_realistic_severity_mix(vulnerable):
    counts = {s: sum(f.severity == s for f in vulnerable.findings) for s in ("Critical", "High", "Medium", "Low")}
    assert counts["Critical"] >= 2 and counts["Medium"] >= 3 and counts["Low"] >= 1
    assert counts["High"] < len(vulnerable.findings)  # not everything is High


def test_safe_fixture_has_no_custom_rule_findings():
    result = scan_sources({"safe_app.py": (FIXTURES / "safe_app.py").read_text()}, options=ScanOptions(bandit=False, ruff=False))
    assert result.findings == [], [(f.rule_id, f.line) for f in result.findings]


def test_findings_have_all_required_fields(vulnerable):
    for f in vulnerable.findings:
        d = f.to_dict()
        for field in ("id", "rule_id", "title", "severity", "confidence", "category", "source", "file", "line", "evidence",
                      "explanation", "consequence", "recommendation", "references"):
            assert d[field] not in (None, ""), (f.rule_id, field)


def test_finding_ids_are_unique_and_stable(vulnerable):
    ids = [f.id for f in vulnerable.findings]
    assert len(ids) == len(set(ids))
    again = scan_sources({"vulnerable_app.py": (FIXTURES / "vulnerable_app.py").read_text()}, options=ScanOptions(bandit=False, ruff=False))
    assert ids == [f.id for f in again.findings]


def test_ids_survive_line_shifts():
    a = scan_sources({"a.py": "eval(x)\n"}, options=ScanOptions(bandit=False, ruff=False)).findings[0]
    b = scan_sources({"a.py": "\n\n# moved\neval(x)\n"}, options=ScanOptions(bandit=False, ruff=False)).findings[0]
    assert a.id == b.id and a.line != b.line


def test_duplicate_identical_lines_get_distinct_ids():
    result = scan_sources({"a.py": "eval(x)\neval(x)\n"}, options=ScanOptions(bandit=False, ruff=False))
    assert len({f.id for f in result.findings}) == 2


def test_dangerous_fixture_is_never_executed(tmp_path):
    marker = tmp_path / "pwned"
    code = f"import os\nos.system('touch {marker}')\nexec(\"open('{marker}', 'w')\")\n"
    scan_sources({"evil.py": code})
    assert not marker.exists()
