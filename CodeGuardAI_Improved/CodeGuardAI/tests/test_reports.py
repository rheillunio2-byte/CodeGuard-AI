import csv
import io
import json

import pytest

from codeguard import reports
from codeguard.scanner import ScanOptions, scan_sources

CODE = "import os\nAPI_KEY = 'zq-test-secret-8841'\ndef f(x):\n    eval(x)\n    os.system('=cmd|' + x)\n"


@pytest.fixture
def scan():
    d = scan_sources({"app.py": CODE}, name="app.py", options=ScanOptions(bandit=False, ruff=False)).to_dict()
    d["ai_review"] = {"text": "## Priority fixes\nRotate the key now.\n```python\nx = 1\n```", "model": "mock", "ai_generated": True}
    return d


def test_csv_has_real_rows_and_all_columns(scan):
    rows = list(csv.DictReader(io.StringIO(reports.to_csv(scan))))
    assert len(rows) == len(scan["findings"]) > 0
    assert list(rows[0]) == reports.CSV_COLUMNS
    assert {r["rule_id"] for r in rows} >= {"CG001", "CG010", "CG030"}
    assert all(r["recommendation"] and r["line"].isdigit() for r in rows)


def test_csv_formula_injection_is_neutralised():
    assert reports._csv_safe("=HYPERLINK(1)") == "'=HYPERLINK(1)" and reports._csv_safe("@x") == "'@x" and reports._csv_safe("plain") == "plain"
    scan = {"findings": [{"id": "x", "rule_id": "R", "title": "=EVIL()", "severity": "Low", "confidence": "Low", "file": "+f.py", "line": 1, "evidence": "-1+1"}]}
    row = next(csv.DictReader(io.StringIO(reports.to_csv(scan))))
    assert row["title"].startswith("'=") and row["file"].startswith("'+") and row["evidence"].startswith("'-")


def test_json_report_structure_and_statistics_match_scan(scan):
    data = json.loads(reports.to_json(scan))
    assert data["summary"]["total"] == len(scan["findings"]) == len(data["findings"])
    assert sum(data["summary"]["by_severity"].values()) == data["summary"]["total"]
    assert data["scan"]["name"] == "app.py" and data["limitations"] and data["tools"]
    assert data["ai_review"]["ai_generated"] is True


def test_filtered_export_contains_only_selected_findings(scan):
    chosen = [f for f in scan["findings"] if f["rule_id"] == "CG001"]
    data = json.loads(reports.to_json(scan, chosen))
    assert data["summary"]["total"] == len(chosen) and data["summary"]["filtered"] is True
    assert len(list(csv.DictReader(io.StringIO(reports.to_csv(scan, chosen))))) == len(chosen)


def test_reports_never_contain_secrets(scan):
    text = reports.to_csv(scan) + reports.to_json(scan)
    assert "zq-test-secret-8841" not in text
    pdf = reports.to_pdf(scan)
    assert b"zq-test-secret-8841" not in pdf


def test_pdf_is_a_valid_document_with_real_content(scan):
    pdf = reports.to_pdf(scan)
    assert pdf.startswith(b"%PDF") and len(pdf) > 3000
    try:
        from pypdf import PdfReader
    except ImportError:
        return
    text = "".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    for needle in ("app.py", "Severity distribution", "CG001", "Analysis limitations", "AI review summary"):
        assert needle in text


def test_pdf_handles_empty_and_unicode_findings():
    empty = scan_sources({"a.py": "x = 1\n"}, options=ScanOptions(bandit=False, ruff=False)).to_dict()
    assert reports.to_pdf(empty).startswith(b"%PDF")
    uni = scan_sources({"é.py": "eval('日本語 <b>&')\n"}, options=ScanOptions(bandit=False, ruff=False)).to_dict()
    assert reports.to_pdf(uni).startswith(b"%PDF")


def test_empty_scan_report_does_not_invent_findings():
    empty = scan_sources({"a.py": "x = 1\n"}, options=ScanOptions(bandit=False, ruff=False)).to_dict()
    assert json.loads(reports.to_json(empty))["summary"]["total"] == 0
    assert reports.to_csv(empty).strip().count("\n") == 0
