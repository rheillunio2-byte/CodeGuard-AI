"""History page: list, open, compare, export and delete saved scans."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from codeguard.history import compare_scans
from codeguard.scanner import ScanResult
from ui import components as ui
from ui.scan_view import render_scan_tabs
from ui.styles import SEVERITY_ICONS


def render(store, history_enabled: bool) -> None:
    st.markdown("<div class='cg-kicker'>CodeGuard / history</div><div class='cg-title'>Scan history</div>", unsafe_allow_html=True)
    ui.callout(
        f"<b>Where it is stored:</b> {ui.esc(store.location)}. <b>What is stored:</b> scan metadata and findings (secrets redacted); "
        "<b>never your source code</b>. Nothing is uploaded anywhere. "
        + ("Local history is a plain file on this computer: anyone with access to it can read it, and on a shared or hosted deployment all visitors would share it "
           "(set <code>CODEGUARD_HISTORY=session</code> there)." if store.kind == "local" else "Session history disappears when the browser session ends.")
        + ("" if history_enabled else " <b>Saving is currently switched off in the sidebar.</b>"))
    rows = store.list_scans()
    if not rows:
        ui.empty_state("No saved scans", "Scans you run are saved here automatically while 'Save scans to history' is on.")
        return
    frame = pd.DataFrame([{
        "Date (UTC)": r["created_at"].replace("T", " ")[:16], "Name": r["name"], "Type": r["mode"], "Files": r["files"], "Total": r["total"],
        f"{SEVERITY_ICONS['Critical']} Crit": r["critical"], f"{SEVERITY_ICONS['High']} High": r["high"], "Medium": r["medium"], "Low": r["low"],
        "AI": "yes" if r["has_ai"] else "", "ID": r["scan_id"],
    } for r in rows])
    st.caption(f"{len(rows)} saved scan(s). Select a row to open it.")
    event = st.dataframe(frame, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key="hist_table")
    picked = event.selection.rows if event and event.selection else []
    tab_open, tab_compare, tab_manage = st.tabs(["Open scan", "Compare two scans", "Delete"])

    with tab_open:
        if not picked:
            st.info("Select a scan in the table above.")
        else:
            data = store.get(rows[picked[0]]["scan_id"])
            if data:
                st.caption("Saved scans show findings and evidence only; the original source code is not kept, so code fixes and new AI reviews need a fresh scan.")
                render_scan_tabs(ScanResult.from_dict(data), f"hist_{data['scan_id']}", live=False)

    with tab_compare:
        if len(rows) < 2:
            st.info("You need at least two saved scans to compare.")
        else:
            labels = {r["scan_id"]: f"{r['created_at'][:16].replace('T', ' ')} · {r['name']} · {r['total']} findings" for r in rows}
            c1, c2 = st.columns(2)
            old_id = c1.selectbox("Earlier scan (baseline)", list(labels), index=min(1, len(rows) - 1), format_func=labels.get, key="cmp_old")
            new_id = c2.selectbox("Later scan", list(labels), index=0, format_func=labels.get, key="cmp_new")
            if old_id == new_id:
                st.warning("Choose two different scans.")
            else:
                diff = compare_scans(store.get(old_id), store.get(new_id))
                ui.metric_row([("New", len(diff["new"]), "not in baseline"), ("Resolved", len(diff["resolved"]), "gone since baseline"),
                               ("Still present", len(diff["persisting"])), ("Total change", f"{diff['new_total'] - diff['old_total']:+d}")])
                st.caption("Findings are matched by rule, file and code evidence, so moving a line does not make it 'new'. Renamed files or edited lines do.")
                for title, key in (("New findings", "new"), ("Resolved findings", "resolved"), ("Still present", "persisting")):
                    items = diff[key]
                    with st.expander(f"{title} ({len(items)})", expanded=key != "persisting" and bool(items)):
                        if items:
                            st.dataframe(pd.DataFrame([{"Severity": f"{SEVERITY_ICONS.get(f['severity'], '')} {f['severity']}", "Rule": f["rule_id"],
                                                        "Title": f["title"], "File": f["file"], "Line": f["line"]} for f in items]), hide_index=True, width="stretch")
                        else:
                            st.caption("None.")

    with tab_manage:
        if picked:
            target = rows[picked[0]]
            st.markdown(f"Selected: **{ui.esc(target['name'])}** ({target['created_at'][:16].replace('T', ' ')})", unsafe_allow_html=True)
            confirm = st.checkbox("Yes, delete this saved scan", key="hist_confirm_one")
            if st.button("Delete selected scan", disabled=not confirm):
                store.delete(target["scan_id"])
                st.rerun()
        else:
            st.info("Select a scan in the table to delete it.")
        st.divider()
        confirm_all = st.checkbox("I want to delete ALL saved scans", key="hist_confirm_all")
        if st.button("Clear all history", disabled=not confirm_all):
            store.clear()
            st.rerun()
