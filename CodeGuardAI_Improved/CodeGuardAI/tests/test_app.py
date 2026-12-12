"""The Streamlit app starts and the main flows run without exceptions."""
import pathlib

import pytest

pytest.importorskip("streamlit")
import streamlit as st
from streamlit.testing.v1 import AppTest

APP = str(pathlib.Path(__file__).resolve().parent.parent / "app.py")


def fresh():
    st.cache_resource.clear()  # each test gets its own history store
    return AppTest.from_file(APP, default_timeout=90).run()


def test_app_starts_with_nothing_scanned():
    at = fresh()
    assert not at.exception
    assert any("No scan yet" in m.value for m in at.markdown)
    assert at.button[0].label.endswith("Run scan")


def test_scan_flow_shows_results_tabs_and_success():
    at = fresh()
    at.button[0].click().run()
    assert not at.exception
    assert any("Scan complete" in s.value for s in at.success)
    assert [t.label for t in at.tabs][:3] == ["📊 Findings", "🧩 Code & fixes", "✦ AI review"]


def test_empty_code_disables_scan():
    at = fresh()
    at.text_area(key="code_input").set_value("").run()
    assert at.button[0].disabled


def test_oversized_code_is_reported_not_crashing():
    at = fresh()
    at.text_area(key="code_input").set_value("x = 1\n" * 40_000).run()
    at.button[0].click().run()
    assert not at.exception and any("too large" in e.value for e in at.error)


def test_syntax_error_input_is_handled():
    at = fresh()
    at.text_area(key="code_input").set_value("def (:\n").run()
    at.button[0].click().run()
    assert not at.exception and any("Scan complete" in s.value for s in at.success)


def test_dashboard_empty_state_has_no_fabricated_numbers():
    at = fresh()
    at.radio(key="nav").set_value("📊 Dashboard").run()
    assert not at.exception
    assert any("No scan data yet" in m.value for m in at.markdown)
    assert not any("Total findings" in m.value for m in at.markdown)


def test_dashboard_and_history_after_scans():
    at = fresh()
    at.button[0].click().run()
    at.text_area(key="code_input").set_value("import os\nos.system(x)\n").run()
    at.button[0].click().run()
    for page in ("📊 Dashboard", "🗂 History", "ⓘ About"):
        at.radio(key="nav").set_value(page).run()
        assert not at.exception, page
    at.radio(key="nav").set_value("📊 Dashboard").run()
    assert any("Total scans" in m.value for m in at.markdown)


def test_history_can_be_disabled():
    at = fresh()
    at.toggle(key="opt_history").set_value(False).run()
    at.button[0].click().run()
    at.radio(key="nav").set_value("🗂 History").run()
    assert not at.exception and any("No saved scans" in m.value for m in at.markdown)


def test_ai_buttons_are_disabled_without_api_key_and_consent():
    at = fresh()
    at.button[0].click().run()
    ai = [b for b in at.button if "Generate AI review" in b.label]
    assert ai and ai[0].disabled
    assert any("not configured" in i.value for i in at.info)
