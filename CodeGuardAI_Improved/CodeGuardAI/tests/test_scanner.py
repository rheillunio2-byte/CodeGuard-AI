import pytest

from codeguard.archive import MAX_FILE_CHARS, MAX_PY_FILES
from codeguard.history import compare_scans
from codeguard.scanner import ScanOptions, ScanResult, scan_sources

OFF = ScanOptions(bandit=False, ruff=False)


def test_multiple_files_get_file_specific_findings():
    result = scan_sources({"pkg/a.py": "eval(x)\n", "pkg/b.py": "import os\nos.system(cmd)\n", "c.py": "x = 1\n"}, options=OFF)
    assert result.mode == "project" and len(result.files) == 3
    assert {(f.file, f.rule_id) for f in result.findings} == {("pkg/a.py", "CG001"), ("pkg/b.py", "CG010")}


def test_single_vs_project_mode():
    assert scan_sources({"a.py": "x=1\n"}, options=OFF).mode == "single"
    assert scan_sources({"a.py": "x=1\n", "b.py": "y=2\n"}, options=OFF).mode == "project"
    assert scan_sources({"a.py": "x=1\n"}, mode="project", options=OFF).mode == "project"


def test_findings_are_sorted_by_severity_then_confidence():
    result = scan_sources({"a.py": "import hashlib\nhashlib.md5(b'x')\neval(input())\n"}, options=OFF)
    ranks = [("Critical", "High", "Medium", "Low", "Informational").index(f.severity) for f in result.findings]
    assert ranks == sorted(ranks)


def test_empty_sources_produce_clean_result():
    result = scan_sources({}, options=OFF)
    assert result.findings == [] and result.skipped
    assert scan_sources({"a.py": "   \n"}, options=OFF).findings == []


def test_invalid_inputs():
    with pytest.raises(TypeError):
        scan_sources({"a.py": b"bytes"}, options=OFF)
    with pytest.raises(ValueError, match="too large"):
        scan_sources({"a.py": "x" * (MAX_FILE_CHARS + 1)}, options=OFF)
    with pytest.raises(ValueError, match="Too many"):
        scan_sources({f"f{i}.py": "x=1\n" for i in range(MAX_PY_FILES + 1)}, options=OFF)


def test_one_broken_file_does_not_stop_the_project():
    result = scan_sources({"bad.py": "def (:\n", "ok.py": "eval(x)\n"}, options=OFF)
    assert {f.rule_id for f in result.findings} == {"CG000", "CG001"}


def test_progress_callback_reaches_completion():
    seen = []
    scan_sources({"a.py": "x=1\n"}, options=OFF, progress=lambda f, m: seen.append((f, m)))
    assert seen[-1][0] == 1.0 and seen == sorted(seen, key=lambda s: s[0])


def test_scan_dict_roundtrip_contains_no_source_code():
    result = scan_sources({"a.py": "SECRET_SOURCE_MARKER = 1\neval(x)\n"}, options=OFF)
    data = result.to_dict()
    assert "SECRET_SOURCE_MARKER" not in repr(data.get("files")) and "sources" not in data
    again = ScanResult.from_dict(data)
    assert [f.id for f in again.findings] == [f.id for f in result.findings] and again.sources == {}
    assert data["summary"]["total"] == len(result.findings)


def test_compare_scans_new_resolved_persisting():
    old = scan_sources({"a.py": "eval(x)\nexec(y)\n"}, options=OFF).to_dict()
    new = scan_sources({"a.py": "\n# fixed exec\neval(x)\nimport os\nos.system(z)\n"}, options=OFF).to_dict()
    diff = compare_scans(old, new)
    assert [f["rule_id"] for f in diff["new"]] == ["CG010"]
    assert [f["rule_id"] for f in diff["resolved"]] == ["CG002"]
    assert [f["rule_id"] for f in diff["persisting"]] == ["CG001"]  # same finding even though its line moved


def test_limitations_are_always_stated():
    assert any("never runs it" in l for l in scan_sources({"a.py": "x=1\n"}, options=OFF).limitations)
