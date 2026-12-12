"""Security dashboard built only from real scan data."""
from __future__ import annotations

from typing import Any, Dict, List

import altair as alt
import pandas as pd
import streamlit as st

from codeguard.analytics import aggregate, filter_findings
from codeguard.models import SEVERITIES
from ui import components as ui
from ui.styles import SEVERITY_COLORS


def _bar(data: Dict[str, int], label: str, color: str = "#7c8cff", sort=None):
    frame = pd.DataFrame({label: list(data), "Findings": list(data.values())})
    return (alt.Chart(frame).mark_bar(color=color, cornerRadiusEnd=3)
            .encode(y=alt.Y(f"{label}:N", sort=sort or "-x", title=None), x=alt.X("Findings:Q", title=None),
                    tooltip=[label, "Findings"]).properties(height=max(120, 28 * len(frame))))


def render(scans: List[Dict[str, Any]], source_note: str, go_scan) -> None:
    st.markdown("<div class='cg-kicker'>CodeGuard / dashboard</div><div class='cg-title'>Security overview</div>"
                f"<p class='cg-sub'>{ui.esc(source_note)}</p>", unsafe_allow_html=True)
    if not scans:
        ui.empty_state("No scan data yet", "Run your first scan and it will appear here. Charts and counts are computed only from real scans.")
        st.button("Go to Scan", on_click=go_scan, type="primary")
        return

    all_findings = [f for s in scans for f in s.get("findings", [])]
    with st.expander("Filters", expanded=False):
        c1, c2, c3 = st.columns(3)
        sev = c1.multiselect("Severity", SEVERITIES, key="dash_sev")
        cat = c2.multiselect("Category", sorted({f["category"] for f in all_findings}), key="dash_cat")
        tool = c3.multiselect("Source tool", sorted({f["source"] for f in all_findings}), key="dash_tool")
        c4, c5, _ = st.columns(3)
        files = c4.multiselect("File", sorted({f["file"] for f in all_findings}), key="dash_file")
        rules = c5.multiselect("Rule ID", sorted({f["rule_id"] for f in all_findings}), key="dash_rule")
    filtering = any([sev, cat, tool, files, rules])
    view = [{**s, "findings": filter_findings(s.get("findings", []), sev, cat, tool, files, rules)} for s in scans]
    agg = aggregate(view)
    by = agg["by_severity"]
    ui.metric_row([
        ("Total scans", agg["total_scans"]), ("Total findings", agg["total_findings"], "filtered" if filtering else ""),
        ("Critical + High", by["Critical"] + by["High"]), ("Medium + Low", by["Medium"] + by["Low"]), ("Informational", by["Informational"]),
    ])
    if agg["total_findings"] == 0:
        st.write("")
        ui.empty_state("No findings in the current view", "Either the scans found nothing or the filters exclude everything.")
    else:
        st.write("")
        left, right = st.columns(2)
        with left:
            st.markdown("<div class='cg-section'>Findings by severity</div>", unsafe_allow_html=True)
            sev_frame = pd.DataFrame({"Severity": SEVERITIES, "Findings": [by[s] for s in SEVERITIES]})
            st.altair_chart(alt.Chart(sev_frame).mark_bar(cornerRadiusEnd=3).encode(
                y=alt.Y("Severity:N", sort=SEVERITIES, title=None), x=alt.X("Findings:Q", title=None),
                color=alt.Color("Severity:N", scale=alt.Scale(domain=SEVERITIES, range=[SEVERITY_COLORS[s] for s in SEVERITIES]), legend=None),
                tooltip=["Severity", "Findings"]).properties(height=190), width="stretch")
        with right:
            st.markdown("<div class='cg-section'>Findings by category</div>", unsafe_allow_html=True)
            st.altair_chart(_bar(agg["by_category"], "Category"), width="stretch")
        left, right = st.columns(2)
        with left:
            st.markdown("<div class='cg-section'>Findings by analysis tool</div>", unsafe_allow_html=True)
            st.altair_chart(_bar(agg["by_tool"], "Tool", "#a78bfa"), width="stretch")
        with right:
            st.markdown("<div class='cg-section'>Most frequently detected rules</div>", unsafe_allow_html=True)
            st.dataframe(pd.DataFrame(agg["top_rules"]).rename(columns={"rule_id": "Rule", "source": "Tool", "title": "Title", "count": "Count"}),
                         hide_index=True, width="stretch")

    st.markdown("<div class='cg-section'>Scan history trend</div>", unsafe_allow_html=True)
    if len(agg["trend"]) < 2:
        st.caption("A trend needs at least two saved scans. Run more scans to see how findings change over time.")
    else:
        frame = pd.DataFrame(agg["trend"])
        frame["date"] = pd.to_datetime(frame["date"])
        long = frame.melt(id_vars=["date", "scan"], value_vars=["total", "critical_high"], var_name="Series", value_name="Findings")
        long["Series"] = long["Series"].map({"total": "All findings", "critical_high": "Critical + High"})
        st.altair_chart(alt.Chart(long).mark_line(point=True).encode(
            x=alt.X("date:T", title=None, axis=alt.Axis(format="%b %d %H:%M", labelAngle=-30, tickCount=5)), y=alt.Y("Findings:Q", title=None),
            color=alt.Color("Series:N", scale=alt.Scale(range=["#7c8cff", "#ef4444"]), legend=alt.Legend(orient="bottom", title=None)),
            tooltip=["scan", "date:T", "Series", "Findings"]).properties(height=240), width="stretch")
