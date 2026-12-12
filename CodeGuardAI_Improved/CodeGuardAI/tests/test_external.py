"""Bandit / Ruff integration, cross-tool de-duplication and graceful degradation."""
import shutil

import pytest

from codeguard import external
from codeguard.models import Finding
from codeguard.scanner import ScanOptions, merge_findings, scan_sources

needs_bandit = pytest.mark.skipif(not external.find_tool("bandit"), reason="bandit not installed")
needs_ruff = pytest.mark.skipif(not external.find_tool("ruff"), reason="ruff not installed")


@needs_ruff
def test_ruff_finding_without_autofix_does_not_crash():
    """Regression: the old analyzer raised AttributeError when Ruff sent "fix": null."""
    result = scan_sources({"a.py": "print(undefined_name)\n"}, options=ScanOptions(bandit=False))
    f = next(f for f in result.findings if f.rule_id == "F821")
    assert f.source == "Ruff" and f.line == 1 and f.severity == "Medium" and f.confidence == "High"


@needs_ruff
def test_ruff_findings_are_mapped_with_explanations():
    result = scan_sources({"a.py": "import os\n\ndef f(x, items=[]):\n    y = 1\n"}, options=ScanOptions(bandit=False))
    by_rule = {f.rule_id: f for f in result.findings}
    assert by_rule["F401"].severity == "Informational"
    assert by_rule["B006"].severity == "Medium" and by_rule["F841"].line == 4
    assert all(f.explanation and f.recommendation and f.category == "Code Quality" for f in result.findings)


@needs_ruff
def test_ruff_syntax_errors_are_reported_once_as_cg000():
    result = scan_sources({"bad.py": "def (:\n"}, options=ScanOptions(bandit=False))
    assert [f.rule_id for f in result.findings] == ["CG000"]


@needs_bandit
def test_bandit_findings_are_mapped():
    result = scan_sources({"a.py": "import requests\nrequests.get('http://x')\n"}, options=ScanOptions(ruff=False))
    f = next(f for f in result.findings if f.rule_id == "B113")
    assert f.source == "Bandit" and f.line == 2 and f.evidence.startswith("requests.get") and f.references


@needs_bandit
def test_same_issue_from_codeguard_and_bandit_is_reported_once():
    result = scan_sources({"a.py": "def f(x):\n    return eval(x)\n"}, options=ScanOptions(ruff=False))
    evals = [f for f in result.findings if f.line == 2 and f.category == "Code Execution"]
    assert len(evals) == 1 and evals[0].source == "CodeGuard" and "Bandit B307" in evals[0].corroborated_by


@needs_bandit
@needs_ruff
def test_bare_except_is_folded_across_all_three_tools():
    result = scan_sources({"a.py": "try:\n    x()\nexcept:\n    pass\n"})
    on_line = [f for f in result.findings if f.line == 3]
    assert len(on_line) == 1 and set(on_line[0].corroborated_by) >= {"Ruff E722", "Bandit B110"}


@needs_bandit
def test_bandit_sql_false_positive_is_downgraded_when_ast_disagrees():
    code = "def page(conn, n):\n    return conn.execute(f'SELECT * FROM items LIMIT {int(n)}')\n"
    result = scan_sources({"a.py": code}, options=ScanOptions(ruff=False))
    b608 = [f for f in result.findings if f.rule_id == "B608"]
    assert all(f.severity == "Low" and f.confidence == "Low" and "did not confirm" in f.detail for f in b608)
    assert not any(f.rule_id == "CG020" for f in result.findings)


@needs_bandit
def test_bandit_assert_is_dropped_in_test_files():
    result = scan_sources({"tests/test_a.py": "def test_x():\n    assert 1 == 1\n"}, options=ScanOptions(ruff=False))
    assert not [f for f in result.findings if f.rule_id == "B101"]


def test_merge_findings_unit():
    cg = Finding(rule_id="CG001", title="t", severity="High", confidence="Medium", category="Code Execution", source="CodeGuard", file="a.py", line=3, end_line=5)
    same = Finding(rule_id="B307", title="t", severity="Medium", confidence="High", category="Code Execution", source="Bandit", file="a.py", line=4)
    other_file = Finding(rule_id="B307", title="t", severity="Medium", confidence="High", category="Code Execution", source="Bandit", file="b.py", line=4)
    other_rule = Finding(rule_id="B113", title="t", severity="Medium", confidence="High", category="Other", source="Bandit", file="a.py", line=4)
    merged = merge_findings([cg], [same, other_file, other_rule], lambda f: False)
    assert {(f.rule_id, f.file) for f in merged} == {("CG001", "a.py"), ("B307", "b.py"), ("B113", "a.py")}
    assert cg.corroborated_by == ["Bandit B307"]


def test_scan_works_when_external_tools_are_missing(monkeypatch):
    monkeypatch.setattr(external, "find_tool", lambda name: None)
    result = scan_sources({"a.py": "eval(x)\n"})
    assert any(f.rule_id == "CG001" for f in result.findings)
    status = {t["name"]: t for t in result.tools}
    assert status["Bandit"]["ran"] is False and "not installed" in status["Bandit"]["message"]
    assert any("did not run" in l for l in result.limitations)


def test_external_tools_can_be_switched_off():
    result = scan_sources({"a.py": "eval(x)\n"}, options=ScanOptions(bandit=False, ruff=False))
    assert result.tools_run == ["CodeGuard"]


def test_tool_timeout_is_handled(monkeypatch):
    import subprocess

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("bandit", 1)

    monkeypatch.setattr(external, "_run", slow)
    result = scan_sources({"a.py": "eval(x)\n"}, options=ScanOptions(ruff=False)) if external.find_tool("bandit") else None
    if result:
        assert any("timed out" in t["message"] for t in result.tools)
        assert any(f.rule_id == "CG001" for f in result.findings)


def test_temp_directory_is_cleaned_up(monkeypatch):
    import tempfile
    created = []
    real = tempfile.TemporaryDirectory

    class Spy(real):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            created.append(self.name)

    monkeypatch.setattr(external.tempfile, "TemporaryDirectory", Spy)
    scan_sources({"a.py": "x = 1\n"})
    import os
    assert created and not any(os.path.exists(p) for p in created)


def test_path_escape_in_source_names_is_refused(tmp_path):
    out = external.run_external_tools({"../../escape.py": "x = 1\n"}, bandit=False, ruff=False)
    assert out == {}
    results = external.run_external_tools({"../../escape.py": "x = 1\n"}, bandit=True, ruff=True)
    assert not (tmp_path / "escape.py").exists()
