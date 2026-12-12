"""Gemini review tab: explicit consent, streaming output, clearly separated from findings."""
from __future__ import annotations

from datetime import datetime, timezone

import streamlit as st

import ai_reviewer
from codeguard.scanner import ScanResult
from ui import components as ui


def consent_and_config():
    """Returns (config, consent). Rendered inside the AI tab."""
    base = ai_reviewer.AIConfig.from_env()
    c1, c2 = st.columns([2, 1])
    choice = c1.selectbox("Gemini model", ai_reviewer.MODEL_PRESETS + ["Custom…"],
                          index=ai_reviewer.MODEL_PRESETS.index(base.model) if base.model in ai_reviewer.MODEL_PRESETS else 0,
                          help="Any model id your key can access. Default comes from GEMINI_MODEL.")
    model = c1.text_input("Custom model id", value=base.model) if choice == "Custom…" else choice
    timeout = c2.number_input("Timeout (s)", min_value=5, max_value=300, value=int(base.timeout_s), step=5)
    base.model, base.timeout_s = model, float(timeout)
    consent = st.checkbox("I understand my code will be sent to Google Gemini", key="ai_consent",
                          help="Secrets such as passwords and API keys are redacted first, but the rest of your code leaves this machine.")
    return base, consent


def render(scan: ScanResult, config: ai_reviewer.AIConfig, consent: bool, store=None, save_history: bool = False) -> None:
    ui.callout(
        "<b>What is sent:</b> the redacted source of the scanned files (up to "
        f"{config.max_input_chars:,} characters) plus the analyzer's findings (rule, severity, confidence, redacted evidence) to <b>Google Gemini</b>. "
        "Static scanning never leaves this machine. Detected passwords, keys and tokens are replaced with <code>&lt;REDACTED&gt;</code> before sending.", "ai")
    if not config.configured:
        st.info("Gemini is not configured. Add `GEMINI_API_KEY` to a `.env` file (see `.env.example`) and restart. The static analysis above works without it.")
    run = st.button("✦ Generate AI review", type="primary", disabled=not (consent and config.configured and scan.sources),
                    help="Requires consent, an API key and a live scan (saved scans do not keep source code).")
    if run:
        placeholder = st.container()
        meta: dict = {}
        try:
            with placeholder:
                st.markdown(ui.badge("AI-generated · not verified by static analysis", "ai"), unsafe_allow_html=True)
                with st.status("Gemini is reviewing your code…", expanded=True) as status:
                    text = st.write_stream(ai_reviewer.stream_review(scan.sources, scan.findings, config, meta_out=meta, known_secrets=scan.secret_values))
                    text = ai_reviewer.scrub(text, config.api_key, scan.secret_values)
                    status.update(label="AI review complete", state="complete", expanded=False)
            review = {"text": text, "model": config.model, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                      "files_sent": meta.get("files_sent", []), "findings_sent": meta.get("findings_sent", 0),
                      "truncated": bool(meta.get("truncated")), "ai_generated": True, "disclaimer": ai_reviewer.AI_DISCLAIMER}
            scan.ai_review = review
            if store is not None and save_history:
                store.attach_ai_review(scan.scan_id, review)
        except ai_reviewer.AIError as exc:
            st.error(f"AI review unavailable: {exc}")
            st.caption("Your static-analysis results are unaffected.")
        return
    if scan.ai_review:
        r = scan.ai_review
        st.markdown(ui.badge("AI-generated · not verified by static analysis", "ai") + ui.badge(r.get("model", ""), "neutral"), unsafe_allow_html=True)
        st.caption(f"Based on {r.get('findings_sent', 0)} finding(s) from: {', '.join(r.get('files_sent', [])) or 'n/a'}. {ai_reviewer.AI_DISCLAIMER}")
        st.markdown(r["text"])
    else:
        ui.empty_state("No AI review yet", "Run a scan, accept the consent box, then generate a review. It appears here, separate from the verified findings.")
