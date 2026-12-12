"""Scan results: summary, filters, findings table and the six-part explanation."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

import pandas as pd
import streamlit as st

from codeguard.analytics import filter_findings
from codeguard.models import SEVERITIES, SEVERITY_RANK, severity_counts
from codeguard.scanner import ScanResult
from ui import components as ui
from ui.styles import SEVERITY_ICONS


def render_summary(scan: ScanResult) -> None:
    findings = [f.to_dict() for f in scan.findings]
    counts = severity_counts(findings)
    kind = f"PROJECT ANALYSIS · {len(scan.files)} files" if scan.mode == "project" else "SINGLE-FILE ANALYSIS"
    tools = " ".join(
        ui.badge(f"{t['name']} {t.get('version', '')}".strip(), "ok" if t.get("ran") else "Medium") for t in scan.tools
    )
    st.markdown(
        f"{ui.badge(kind, 'ai' if scan.mode == 'project' else 'neutral')} <b>{ui.esc(scan.name)}</b> "
        f"<span class='cg-muted'>· {ui.esc(scan.created_at.replace('T', ' ').replace('+00:00', ' UTC'))} · {scan.duration_s:.1f}s</span><br>"
        f"<span class='cg-muted'>Tools:</span> {tools}",
        unsafe_allow_html=True,
    )
    st.write("")
    ui.metric_row([("Total findings", len(findings)), ("Critical", counts["Critical"]), ("High", counts["High"]),
                   ("Medium", counts["Medium"]), ("Low", counts["Low"]), ("Informational", counts["Informational"])])
    for tool in scan.tools:
        if not tool.get("ran") and tool["name"] != "CodeGuard":
            st.warning(f"{tool['name']} did not run: {tool.get('message') or 'unavailable'}. Other checks completed normally.")
    if scan.suppressed:
        st.caption(f"{scan.suppressed} finding(s) hidden by `# codeguard: ignore` / `# nosec` comments in the code.")
    if scan.skipped:
        with st.expander(f"{len(scan.skipped)} file(s) skipped or noted"):
            for item in scan.skipped:
                st.markdown(f"- `{item['file']}`: {item['reason']}")


def file_table(scan: ScanResult) -> pd.DataFrame:
    rows = []
    for rec in scan.files:
        mine = [f for f in scan.findings if f.file == rec["name"]]
        worst = min((f.severity for f in mine), key=lambda s: SEVERITY_RANK[s], default="-")
        rows.append({"File": rec["name"], "Lines": rec["lines"], "Findings": len(mine),
                     "Worst": f"{SEVERITY_ICONS.get(worst, '')} {worst}".strip() if mine else "✅ none"})
    return pd.DataFrame(rows).sort_values("Findings", ascending=False)


def filter_bar(findings: List[Dict[str, Any]], key: str) -> List[Dict[str, Any]]:
    def options(field: str) -> List[str]:
        return sorted({f[field] for f in findings})

    with st.expander("Filters", expanded=False):
        c1, c2, c3 = st.columns(3)
        sev = c1.multiselect("Severity", [s for s in SEVERITIES if s in options("severity")], key=f"{key}_sev")
        cat = c2.multiselect("Category", options("category"), key=f"{key}_cat")
        tool = c3.multiselect("Source tool", options("source"), key=f"{key}_tool")
        c4, c5, c6 = st.columns(3)
        files = c4.multiselect("File", options("file"), key=f"{key}_file")
        rule = c5.multiselect("Rule ID", options("rule_id"), key=f"{key}_rule")
        conf = c6.multiselect("Confidence", ["High", "Medium", "Low"], key=f"{key}_conf")
        text = st.text_input("Search title, evidence or ID", key=f"{key}_text")
    return filter_findings(findings, sev, cat, tool, files, rule, conf, text)


def render_findings(scan: ScanResult, key: str) -> Optional[Dict[str, Any]]:
    findings = [f.to_dict() for f in scan.findings]
    if not findings:
        ui.empty_state("No findings reported", "The enabled checks found nothing. This does not guarantee the code is secure; see 'Scan details' for what was and was not checked.")
        return None
    if scan.mode == "project":
        st.markdown("<div class='cg-section'>Files in this project</div>", unsafe_allow_html=True)
        st.dataframe(file_table(scan), hide_index=True, width="stretch")
    st.markdown("<div class='cg-section'>Findings</div>", unsafe_allow_html=True)
    shown = filter_bar(findings, key)
    st.session_state[f"{key}_shown"] = shown
    st.caption(f"Showing {len(shown)} of {len(findings)} findings. Select a row to read the full explanation.")
    if not shown:
        ui.empty_state("No findings match these filters", "Clear a filter to see more results.")
        return None
    frame = pd.DataFrame([{
        "Severity": f"{SEVERITY_ICONS.get(f['severity'], '')} {f['severity']}", "Confidence": f["confidence"], "Status": f["status"],
        "Rule": f["rule_id"], "Title": f["title"], "File": f["file"], "Line": f["line"], "Tool": f["source"], "Category": f["category"], "ID": f["id"],
    } for f in shown])
    event = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key=f"{key}_table",
                         column_config={"Line": st.column_config.NumberColumn("Line", format="%d", width="small"),
                                        "Title": st.column_config.TextColumn("Title", width="large")})
    picked = event.selection.rows if event and event.selection else []
    return shown[picked[0]] if picked else None


def render_finding_detail(f: Dict[str, Any], source: Optional[str]) -> None:
    st.markdown("<div class='cg-section'>Finding explained</div>", unsafe_allow_html=True)
    ui.step(1, "What was detected?")
    st.markdown(
        f"{ui.severity_badge(f['severity'])}{ui.badge('Confidence: ' + f['confidence'], 'neutral')}"
        f"{ui.badge(f['status'], 'ok' if f['status'] == 'Confirmed' else 'neutral')}{ui.badge(f['category'], 'neutral')}<br>"
        f"<b>{ui.esc(f['title'])}</b> <span class='cg-muted'>({ui.esc(f['source'])} · {ui.esc(f['rule_id'])} · {ui.esc(f['id'])})</span>",
        unsafe_allow_html=True,
    )
    if f.get("detail"):
        st.markdown(f"<div class='cg-muted' style='margin-top:.35rem'>{ui.esc(f['detail'])}</div>", unsafe_allow_html=True)
    if f.get("corroborated_by"):
        st.caption("Independently reported by: " + ", ".join(f["corroborated_by"]))
    if f["status"] != "Confirmed" or f["confidence"] == "Low":
        st.caption("This is a lead to review, not proof of a vulnerability. Confidence tells you how sure CodeGuard is; severity tells you how bad it would be if real.")

    ui.step(2, "Where was it detected?")
    st.markdown(f"`{f['file']}` · line **{f['line']}**" + (f" (to {f['end_line']})" if f.get("end_line") and f["end_line"] != f["line"] else ""))
    block = ui.code_context_html(source, f["line"], f.get("end_line")) if source else ""
    st.markdown(block or ui.evidence_html(f.get("evidence", "")), unsafe_allow_html=True)
    if f.get("related_lines"):
        st.caption("Related: the query/command string is built on line " + ", ".join(map(str, f["related_lines"])) + ".")

    ui.step(3, "Why could it be a problem?")
    st.markdown(f.get("explanation") or "_No explanation is available for this rule._")
    ui.step(4, "What could happen if it is exploited?")
    st.markdown(f.get("consequence") or "_Depends on how the flagged code is used._")
    ui.step(5, "How can it be fixed?")
    st.markdown(f.get("recommendation") or "_See the rule documentation._")
    refs = ui.references_md(f.get("references") or [])
    if refs:
        with st.expander("References and documentation"):
            st.markdown(refs)
    ui.step(6, "What would safer code look like?")
    if f.get("vulnerable_example") or f.get("safe_example"):
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("<span class='cg-muted'>❌ Vulnerable pattern</span>", unsafe_allow_html=True)
            st.code(f.get("vulnerable_example") or "—", language="python")
        with c2:
            st.markdown("<span class='cg-muted'>✅ Safer version</span>", unsafe_allow_html=True)
            st.code(f.get("safe_example") or "—", language="python")
        st.caption("Generic teaching examples for this kind of issue, not a rewrite of your code. Adapt them and test the result.")
    else:
        st.markdown("_No example is available for this rule; follow the recommendation above._")
    if f.get("suggested_fix"):
        fix = f["suggested_fix"]
        st.markdown(f"**Quick fix suggestion:** replace `{fix['old']}` with `{fix['new']}`. Preview it in the **Code & fixes** tab.")


def render_scan_details(scan: ScanResult) -> None:
    st.markdown("<div class='cg-section'>Tools</div>", unsafe_allow_html=True)
    st.dataframe(pd.DataFrame([{"Tool": t["name"], "Version": t.get("version", ""), "Ran": "yes" if t.get("ran") else "no",
                                "Notes": t.get("message", "")} for t in scan.tools]), hide_index=True, width="stretch")
    st.markdown("<div class='cg-section'>Files</div>", unsafe_allow_html=True)
    st.dataframe(pd.DataFrame(scan.files).rename(columns={"name": "File", "lines": "Lines", "chars": "Characters", "sha256": "SHA-256 (first 16)"}),
                 hide_index=True, width="stretch")
    st.markdown("<div class='cg-section'>What this scan can and cannot tell you</div>", unsafe_allow_html=True)
    for item in scan.limitations:
        st.markdown(f"- {item}")
