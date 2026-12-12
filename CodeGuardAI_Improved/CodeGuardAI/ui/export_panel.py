"""Report downloads (CSV, JSON, PDF) for a scan dictionary."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import streamlit as st

from codeguard import reports
from ui import components as ui


def render(scan: Dict[str, Any], key: str, filtered: Optional[List[Dict[str, Any]]] = None) -> None:
    findings = scan.get("findings", [])
    use_filtered = False
    if filtered is not None and len(filtered) != len(findings):
        use_filtered = st.radio("Include", [f"All findings ({len(findings)})", f"Current filter ({len(filtered)})"], horizontal=True, key=f"{key}_scope").startswith("Current")
    chosen = filtered if use_filtered else None
    base = "codeguard_" + "".join(c if c.isalnum() else "_" for c in (scan.get("name") or "scan"))[:40] + "_" + scan["created_at"][:10]
    c1, c2, c3 = st.columns(3)
    c1.download_button("⬇ CSV (table)", reports.to_csv(scan, chosen).encode("utf-8"), f"{base}.csv", "text/csv", width="stretch", key=f"{key}_csv")
    c2.download_button("⬇ JSON (full data)", reports.to_json(scan, chosen).encode("utf-8"), f"{base}.json", "application/json", width="stretch", key=f"{key}_json")
    pdf_key = f"{key}_pdf_{use_filtered}"
    if pdf_key not in st.session_state:
        if c3.button("Prepare PDF report", width="stretch", key=f"{key}_pdfbtn"):
            try:
                st.session_state[pdf_key] = reports.to_pdf(scan, chosen)
                st.rerun()
            except ImportError:
                st.error("PDF export needs the `reportlab` package: `pip install -r requirements.txt`.")
    else:
        c3.download_button("⬇ PDF report", st.session_state[pdf_key], f"{base}.pdf", "application/pdf", width="stretch", key=f"{key}_pdfdl")
    st.caption("Reports contain only this scan's real results: summary, tools, severity counts, findings with fixes, limitations"
               + (", and the AI review (labelled AI-generated)." if scan.get("ai_review") else ". Generate an AI review first to include one."))
    st.caption("Secrets in evidence are redacted. CSV cells that could be read as spreadsheet formulas are neutralised.")
