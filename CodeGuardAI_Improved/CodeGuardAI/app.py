"""CodeGuard AI - Streamlit entry point.

Run from this folder:  streamlit run app.py
"""
import streamlit as st

from codeguard import __version__
from codeguard.history import open_store
from codeguard.scanner import ScanResult
from ui import components as ui
from ui.dashboard import render as render_dashboard
from ui.history_view import render as render_history
from ui.scan_view import render as render_scan
from ui.styles import CSS

import ai_reviewer

st.set_page_config(page_title="CodeGuard AI", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
st.markdown(CSS, unsafe_allow_html=True)

PAGES = ["🔎 Scan", "📊 Dashboard", "🗂 History", "ⓘ About"]


@st.cache_resource
def _local_store():
    return open_store()


def get_store():
    kind = st.session_state.get("history_kind")
    if kind is None:
        store = _local_store()
        st.session_state["history_kind"] = store.kind
    if st.session_state["history_kind"] == "session":
        if "session_store" not in st.session_state:
            st.session_state["session_store"] = open_store("session")
        return st.session_state["session_store"]
    return _local_store()


def go_scan():
    st.session_state["nav"] = PAGES[0]


store = get_store()
with st.sidebar:
    st.markdown("<div class='cg-kicker'>CODEGUARD / WORKSPACE</div>", unsafe_allow_html=True)
    st.markdown("## 🛡️ CodeGuard AI")
    st.caption(f"Python security review · v{__version__}")
    page = st.radio("Navigate", PAGES, key="nav", label_visibility="collapsed")
    st.divider()
    st.markdown("**Scan options**")
    st.toggle("Bandit · security checks", value=True, key="opt_bandit")
    st.toggle("Ruff · code quality", value=True, key="opt_ruff")
    st.caption("CodeGuard's own AST rules always run.")
    history_on = st.toggle("Save scans to history", value=True, key="opt_history", help="Stores findings (not source code) locally. See the History page.")
    st.divider()
    cfg = ai_reviewer.AIConfig.from_env()
    st.markdown("**Gemini (optional)**")
    st.caption("✅ API key detected" if cfg.configured else "⚪ No API key: static scanning only")
    st.caption("AI review sends redacted code to Google Gemini, only after you tick the consent box.")

if page == PAGES[0]:
    render_scan(store, history_on)
elif page == PAGES[1]:
    saved = [s for s in store.all_scans()]
    live = st.session_state.get("scan")
    scans, note = saved, "Totals, charts and trends from your saved scans."
    if not saved and live is not None:
        scans, note = [live.to_dict()], "Showing only the scan from this session (history is empty or switched off)."
    render_dashboard(scans, note, go_scan)
elif page == PAGES[2]:
    render_history(store, history_on)
else:
    st.markdown("<div class='cg-kicker'>CodeGuard / about</div><div class='cg-title'>About CodeGuard AI</div>", unsafe_allow_html=True)
    st.markdown("""
CodeGuard AI combines three static-analysis layers with an optional AI reviewer:

- **CodeGuard rules**: AST-based checks (code/command execution, injection, secrets, deserialization, file and path handling, cryptography, code quality) with simple untrusted-input tracking.
- **Bandit** and **Ruff**: complementary security and lint checks. Duplicates between tools are merged.
- **Gemini** (optional): explains findings, points out possible false positives and drafts fixes. Its output is always labelled and kept separate from verified findings.
""")
    ui.callout("<b>Not a guarantee.</b> Static analysis cannot find every vulnerability and can report false positives. "
               "<i>Confirmed</i> means the risky pattern is directly visible; <i>Possible</i> means review is needed. Test every suggested fix.", "warn")
    st.markdown("**Known limitations**")
    from codeguard.scanner import LIMITATIONS
    for item in LIMITATIONS:
        st.markdown(f"- {item}")
    st.markdown("**Privacy**: scanning is local and never executes your code. Source code is not stored. History keeps redacted findings in a local file. "
                "Code leaves your machine only when you opt in to a Gemini request.")
