"""The Scan page: input (paste / files / ZIP), progress, and the results tabs."""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

import streamlit as st

import ai_reviewer
from codeguard.archive import ArchiveError, MAX_ARCHIVE_BYTES, MAX_FILE_CHARS, read_py_upload, read_zip
from codeguard.scanner import ScanOptions, ScanResult, scan_sources
from ui import ai_panel, code_fix, components as ui, export_panel, results

SAMPLE = '''import os
import subprocess
import yaml


def run_command(user_input):
    result = eval(user_input)
    os.system("echo " + user_input)
    return result


def load(text):
    return yaml.load(text)


API_KEY = "a8f5f167f44f4964e6c998dee827110c"
'''


def _collect_uploads(files) -> Tuple[Dict[str, str], List[Dict[str, str]], bool]:
    """Validate uploads. Returns (sources, skipped, is_project). Raises ArchiveError."""
    sources: Dict[str, str] = {}
    skipped: List[Dict[str, str]] = []
    used_zip = False
    for upload in files:
        data = upload.getvalue()
        if upload.name.lower().endswith(".zip"):
            used_zip = True
            contents = read_zip(data)
            skipped.extend(contents.skipped)
            for name, text in contents.sources.items():
                sources[name if name not in sources else f"{upload.name}/{name}"] = text
            if contents.ignored:
                skipped.append({"file": upload.name, "reason": f"{contents.ignored} non-Python or ignored files were not scanned"})
        else:
            name, text = read_py_upload(upload.name, data)
            key, n = name, 2
            while key in sources:
                key, n = f"{n}_{name}", n + 1
            sources[key] = text
    return sources, skipped, used_zip or len(sources) > 1


def render(store, save_history: bool) -> None:
    st.markdown("<div class='cg-kicker'>CodeGuard / scan</div><div class='cg-title'>Scan Python code</div>"
                "<p class='cg-sub'>Paste a snippet, upload files, or upload a ZIP of a project. Code is analyzed statically and is never executed.</p>",
                unsafe_allow_html=True)
    ui.step(1, "Choose what to scan")
    source_mode = st.radio("Input", ["Paste code", "Upload .py files or a ZIP project"], horizontal=True, label_visibility="collapsed")
    sources: Dict[str, str] = {}
    skipped: List[Dict[str, str]] = []
    mode: Optional[str] = None
    name = ""
    error: Optional[str] = None
    if source_mode == "Paste code":
        if "code_input" not in st.session_state:
            st.session_state["code_input"] = SAMPLE
        code = st.text_area("Python source code", key="code_input", height=300, label_visibility="collapsed", placeholder="Paste Python code here…")
        sources, mode, name = ({"pasted_code.py": code}, "single", "pasted_code.py") if code.strip() else ({}, "single", "pasted_code.py")
        st.caption(f"**Single-file analysis** · up to {MAX_FILE_CHARS:,} characters.")
    else:
        uploads = st.file_uploader("Python files or ZIP", type=["py", "zip"], accept_multiple_files=True, label_visibility="collapsed",
                                   help=f"ZIP archives up to {MAX_ARCHIVE_BYTES // (1024 * 1024)} MB. Entries are read in memory; nothing is extracted to disk and nothing is run.")
        if uploads:
            try:
                sources, skipped, is_project = _collect_uploads(uploads)
                mode = "project" if is_project else "single"
                name = uploads[0].name if len(uploads) == 1 else f"{len(uploads)} uploads"
                if mode == "single":
                    name = next(iter(sources), name)
                label = f"**Project analysis** · {len(sources)} Python files" if mode == "project" else "**Single-file analysis**"
                st.caption(f"{label}. ZIP safety checks passed: no path traversal, symlinks or oversized entries.")
            except ArchiveError as exc:
                error = str(exc)
                st.error(f"Upload rejected: {exc}")
        else:
            st.caption("Accepted: `.py` files and `.zip` archives (up to 200 Python files, 100,000 characters each).")

    ui.step(2, "Run the analysis")
    clicked = st.button("🔎  Run scan", type="primary", disabled=not sources or bool(error))
    if not sources and not error:
        st.caption("Add some code or files to enable scanning.")
    if clicked:
        bar = st.progress(0.0, text="Starting…")
        try:
            options = ScanOptions(bandit=st.session_state.get("opt_bandit", True), ruff=st.session_state.get("opt_ruff", True))
            result = scan_sources(sources, name=name, mode=mode, options=options, skipped=skipped, progress=lambda f, m: bar.progress(min(f, 1.0), text=m))
            st.session_state["scan"] = result
            for k in [k for k in st.session_state if k.startswith(("live_", "sugg::"))]:
                del st.session_state[k]
            if save_history and store is not None:
                store.save(result.to_dict())
            bar.empty()
            st.success(f"Scan complete: {len(result.findings)} finding(s) in {len(result.files)} file(s) · {result.duration_s:.1f}s")
        except (ValueError, TypeError) as exc:
            bar.empty()
            st.error(f"Scan could not run: {exc}")

    scan: Optional[ScanResult] = st.session_state.get("scan")
    if scan is None:
        ui.empty_state("No scan yet", "Run a scan to see findings, explanations and fix suggestions. Nothing is shown until real results exist.")
        return
    st.divider()
    render_scan_tabs(scan, "live", live=True, store=store, save_history=save_history)


def render_scan_tabs(scan: ScanResult, key: str, live: bool, store=None, save_history: bool = False) -> None:
    results.render_summary(scan)
    labels = ["📊 Findings", "🧩 Code & fixes", "✦ AI review", "⬇ Export", "ⓘ Scan details"] if live else ["📊 Findings", "✦ AI review", "⬇ Export", "ⓘ Scan details"]
    tabs = dict(zip(labels, st.tabs(labels)))
    with tabs["📊 Findings"]:
        selected = results.render_findings(scan, key)
        if selected:
            results.render_finding_detail(selected, scan.sources.get(selected["file"]))
    if live:
        config, consent = None, False
        with tabs["✦ AI review"]:
            config, consent = ai_panel.consent_and_config()
            ai_panel.render(scan, config, consent, store, save_history)
        with tabs["🧩 Code & fixes"]:
            code_fix.render(scan, config or ai_reviewer.AIConfig.from_env(), consent)
    else:
        with tabs["✦ AI review"]:
            if scan.ai_review:
                st.markdown(ui.badge("AI-generated · not verified by static analysis", "ai"), unsafe_allow_html=True)
                st.markdown(scan.ai_review["text"])
            else:
                ui.empty_state("No AI review was saved with this scan", "")
    with tabs["⬇ Export"]:
        export_panel.render(scan.to_dict(), key, st.session_state.get(f"{key}_shown"))
    with tabs["ⓘ Scan details"]:
        results.render_scan_details(scan)
