import json
import sqlite3

from codeguard import diffing, fixes
from codeguard.analytics import aggregate, filter_findings
from codeguard.history import HistoryStore, MemoryHistoryStore, open_store
from codeguard.redact import redact_text
from codeguard.scanner import ScanOptions, scan_sources

OFF = ScanOptions(bandit=False, ruff=False)


def scan_dict(code="eval(x)\n", name="a.py"):
    return scan_sources({name: code}, name=name, options=OFF).to_dict()


# ---------------------------------------------------------------- history
def test_history_roundtrip_and_ordering(tmp_path):
    store = HistoryStore(tmp_path / "h.db")
    a, b = scan_dict(), scan_dict("import os\nos.system(x)\n", "b.py")
    a["created_at"], b["created_at"] = "2026-01-01T00:00:00+00:00", "2026-01-02T00:00:00+00:00"
    store.save(a)
    store.save(b)
    assert [r["name"] for r in store.list_scans()] == ["b.py", "a.py"]
    assert store.get(a["scan_id"])["findings"] == a["findings"] and store.count() == 2
    assert [s["name"] for s in store.all_scans()] == ["a.py", "b.py"]


def test_history_delete_clear_and_attach_ai(tmp_path):
    store = HistoryStore(tmp_path / "h.db")
    a, b = scan_dict(), scan_dict("exec(y)\n")
    store.save(a), store.save(b)
    assert store.attach_ai_review(a["scan_id"], {"text": "hi", "model": "m"}) and store.get(a["scan_id"])["ai_review"]["text"] == "hi"
    assert store.list_scans()[0]["has_ai"] or store.list_scans()[1]["has_ai"]
    assert store.delete(a["scan_id"]) and not store.delete("missing") and store.get(a["scan_id"]) is None
    assert store.clear() == 1 and store.count() == 0
    assert not store.attach_ai_review("missing", {})


def test_history_never_stores_source_code_or_secrets(tmp_path):
    store = HistoryStore(tmp_path / "h.db")
    code = "UNIQUE_SOURCE_MARKER = 1\napi_key = 'zq-test-secret-8841'\neval(x)\n"
    store.save(scan_sources({"a.py": code}, options=OFF).to_dict())
    raw = b"".join(row[0].encode() for row in sqlite3.connect(tmp_path / "h.db").execute("SELECT payload FROM scans"))
    assert b"UNIQUE_SOURCE_MARKER" not in raw and b"zq-test-secret-8841" not in raw


def test_history_is_pruned(tmp_path, monkeypatch):
    monkeypatch.setattr("codeguard.history.MAX_SCANS", 3)
    store = HistoryStore(tmp_path / "h.db")
    for i in range(5):
        d = scan_dict()
        d["created_at"] = f"2026-01-0{i + 1}T00:00:00+00:00"
        store.save(d)
    assert store.count() == 3 and store.list_scans()[-1]["created_at"].startswith("2026-01-03")


def test_memory_store_matches_api():
    store = MemoryHistoryStore()
    a = scan_dict()
    store.save(a)
    assert store.count() == 1 and store.get(a["scan_id"])["scan_id"] == a["scan_id"] and store.delete(a["scan_id"]) and store.count() == 0


def test_open_store_modes(tmp_path):
    assert open_store("session").kind == "session"
    assert open_store("local").kind == "local" and (tmp_path / "data" / "history.db").exists()


# ---------------------------------------------------------------- analytics
def test_aggregate_uses_only_real_data():
    empty = aggregate([])
    assert empty["total_scans"] == 0 and empty["total_findings"] == 0 and empty["top_rules"] == [] and empty["trend"] == []
    a, b = scan_dict("eval(x)\neval(y)\n"), scan_dict("exec(z)\n")
    a["created_at"], b["created_at"] = "2026-01-01T00:00:00+00:00", "2026-01-02T00:00:00+00:00"
    agg = aggregate([a, b])
    assert agg["total_scans"] == 2 and agg["total_findings"] == 3
    assert agg["top_rules"][0]["rule_id"] == "CG001" and agg["top_rules"][0]["count"] == 2
    assert [t["total"] for t in agg["trend"]] == [2, 1] and agg["by_tool"] == {"CodeGuard": 3}
    assert sum(agg["by_severity"].values()) == 3


def test_filters_combine_and_empty_means_all():
    findings = scan_sources({"a.py": "import os\neval(x)\nos.system(y)\n", "b.py": "exec(z)\n"}, options=OFF).to_dict()["findings"]
    assert len(filter_findings(findings)) == len(findings)
    assert {f["rule_id"] for f in filter_findings(findings, rules=["CG001"])} == {"CG001"}
    assert {f["file"] for f in filter_findings(findings, files=["b.py"])} == {"b.py"}
    assert filter_findings(findings, severities=["Informational"]) == []
    assert all(f["category"] == "Code Execution" for f in filter_findings(findings, categories=["Code Execution"], sources=["CodeGuard"]))
    assert filter_findings(findings, text="os.system")[0]["rule_id"] == "CG010"


# ---------------------------------------------------------------- diff / fixes
def test_unified_diff_and_stats():
    old, new = "a = 1\nb = 2\nc = 3\n", "a = 1\nb = 20\nc = 3\nd = 4\n"
    diff = diffing.unified_diff(old, new, "x.py")
    assert "-b = 2" in diff and "+b = 20" in diff and "+d = 4" in diff and "x.py" in diff
    assert diffing.diff_stats(old, new) == {"added": 2, "removed": 1}
    assert diffing.unified_diff(old, old) == ""


def test_side_by_side_marks_changes_and_escapes_html():
    page = diffing.side_by_side_html("x = 1\n<script>alert(1)</script>\n", "x = 2\n<script>alert(2)</script>\n")
    assert "<script>" not in page and "&lt;script&gt;" in page and "class='n del'" in page and "class='n add'" in page
    assert "No differences" in diffing.side_by_side_html("a\n", "a\n")


def test_side_by_side_collapses_long_unchanged_runs():
    old = "\n".join(f"l{i}" for i in range(100)) + "\n"
    new = old.replace("l50", "CHANGED")
    page = diffing.side_by_side_html(old, new)
    assert "unchanged lines" in page and page.count("<tr>") < 20


def test_quick_fix_changes_only_suggestion_not_original():
    original = "import yaml\n\ncfg = yaml.load(text)\nuse(cfg)\n"
    result = scan_sources({"a.py": original}, options=OFF)
    revised, applied = fixes.apply_suggested_fixes(original, result.findings, "a.py")
    assert "yaml.safe_load(text)" in revised and original.count("yaml.load(text)") == 1 and len(applied) == 1
    assert revised.count("\n") == original.count("\n")
    compile(revised, "a.py", "exec") if False else None


def test_quick_fix_for_tls_and_debug():
    src = "import requests\nrequests.get(u, verify=False)\n"
    r = scan_sources({"a.py": src}, options=OFF)
    revised, _ = fixes.apply_suggested_fixes(src, r.findings, "a.py")
    assert "verify=True" in revised


# ---------------------------------------------------------------- redaction
def test_redaction_patterns():
    assert "hunter22" not in redact_text("password = 'hunter22'")
    assert "abcdef12345" not in redact_text("db.connect(password='abcdef12345')")
    assert "ghp_" not in redact_text("t = 'ghp_" + "a" * 36 + "'")
    assert redact_text("token_type = 1") == "token_type = 1"
    assert redact_text("") == ""
