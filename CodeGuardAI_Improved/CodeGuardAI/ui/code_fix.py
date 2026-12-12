"""Original vs suggested code: rule-based quick fixes, AI fixes, diff viewer, copy/download."""
from __future__ import annotations

import streamlit as st

import ai_reviewer
from codeguard.diffing import diff_stats, side_by_side_html, unified_diff
from codeguard.fixes import apply_suggested_fixes
from codeguard.scanner import ScanResult
from ui import components as ui


def _sugg_key(scan: ScanResult, name: str) -> str:
    return f"sugg::{scan.scan_id}::{name}"


def _set(key: str, value: str) -> None:
    st.session_state[key] = value


def render(scan: ScanResult, ai_config: ai_reviewer.AIConfig, ai_consent: bool) -> None:
    if not scan.sources:
        ui.empty_state("Source code is not available", "Saved scans keep findings but not your source code. Run a new scan to compare and fix code.")
        return
    ui.callout("<b>Suggestions only.</b> Your original code is never changed. Review every suggestion and run your tests before using it.", "warn")
    names = sorted(scan.sources, key=lambda n: (-sum(f.file == n for f in scan.findings), n))
    name = st.selectbox("File", names, key=f"fixfile_{scan.scan_id}") if len(names) > 1 else names[0]
    original = scan.sources[name]
    skey = _sugg_key(scan, name)
    mine = [f for f in scan.findings if f.file == name]

    quick, ai_col, reset = st.columns([1, 1, 1])
    quick_code, applied = apply_suggested_fixes(original, mine, name)
    quick.button(f"Apply quick fixes ({len(applied)})", disabled=not applied, width="stretch",
                 on_click=_set, args=(skey, quick_code), help="Tiny rule-based substitutions such as yaml.load → yaml.safe_load.")
    ask_ai = ai_col.button("✦ Ask Gemini for a fix", width="stretch", disabled=not ai_consent or not ai_config.configured,
                           help="Sends redacted code + findings to Google Gemini. Enable consent in the AI review tab." if not ai_consent else None)
    reset.button("Reset suggestion", width="stretch", on_click=_set, args=(skey, original))
    if not ai_config.configured:
        st.caption("Gemini fixes need GEMINI_API_KEY (see README). Quick fixes and manual editing work without it.")
    elif not ai_consent:
        st.caption("Tick the consent box in the **AI review** tab to enable Gemini fixes.")

    if ask_ai:
        try:
            with st.spinner("Gemini is drafting a fix…"):
                result = ai_reviewer.suggest_fix(name, original, scan.findings, ai_config, known_secrets=scan.secret_values)
            st.session_state[skey] = result.code
            st.session_state[skey + "::meta"] = result
        except ai_reviewer.AIError as exc:
            st.error(f"AI fix unavailable: {exc}")

    if skey not in st.session_state:
        st.session_state[skey] = quick_code if applied else original
    meta = st.session_state.get(skey + "::meta")
    if meta:
        st.markdown(ui.badge("AI-generated suggestion", "ai") + ui.badge(meta.model, "neutral"), unsafe_allow_html=True)
        if not meta.parses:
            st.error(f"The AI suggestion does not parse as valid Python ({meta.parse_error}). Do not use it as is.")
        if meta.still_has_placeholders:
            st.warning("The suggestion still contains <REDACTED> placeholders. Replace them with environment-variable lookups before use.")
        if meta.explanation:
            with st.expander("What Gemini says it changed"):
                st.markdown(meta.explanation)

    st.markdown("<div class='cg-section'>Suggested code (editable)</div>", unsafe_allow_html=True)
    suggested = st.text_area("Suggested code", key=skey, height=260, label_visibility="collapsed")
    stats = diff_stats(original, suggested)
    st.caption(f"+{stats['added']} added · −{stats['removed']} removed. Edit the box to refine the suggestion; the diff updates automatically.")

    view = st.radio("Diff view", ["Side by side", "Unified diff", "Original", "Suggested"], horizontal=True, key=f"diffview_{scan.scan_id}_{name}")
    if view == "Side by side":
        st.markdown(side_by_side_html(original, suggested), unsafe_allow_html=True)
    elif view == "Unified diff":
        diff = unified_diff(original, suggested, name)
        st.code(diff or "No differences.", language="diff")
    elif view == "Original":
        st.code(original, language="python", line_numbers=True)
    else:
        st.code(suggested, language="python", line_numbers=True)
    st.caption("Use the copy icon at the top-right of the code views to copy. Download saves a separate file; your original is untouched.")
    base = name.rsplit("/", 1)[-1].removesuffix(".py")
    st.download_button("⬇ Download suggested code", suggested.encode("utf-8"), f"{base}.suggested.py", "text/x-python", key=f"dl_sugg_{scan.scan_id}_{name}")
