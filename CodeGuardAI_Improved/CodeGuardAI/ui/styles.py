"""Global CSS: dark, restrained, readable. No animations."""

SEVERITY_COLORS = {
    "Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#60a5fa", "Informational": "#94a3b8",
}
SEVERITY_ICONS = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Informational": "⚪"}

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Inter:wght@400;500;600;700;800&display=swap');
:root { --bg:#0b1120; --panel:#111b30; --panel2:#0e1627; --border:#25334d; --text:#e6edf9; --muted:#94a3b8; --accent:#7c8cff;
        --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#60a5fa; --info:#94a3b8; }
.stApp { background: linear-gradient(180deg,#0f1830 0%,#0b1120 220px); color:var(--text); font-family:'Inter',sans-serif; }
[data-testid="stSidebar"] { background:#0a1020; border-right:1px solid var(--border); }
[data-testid="stHeader"] { background:transparent; }
.block-container { max-width:1400px; padding-top:1.4rem; padding-bottom:3rem; }
footer { visibility:hidden; }
.cg-kicker { color:#93c5fd; font-family:'DM Mono',monospace; font-size:.72rem; letter-spacing:.14em; text-transform:uppercase; }
.cg-title { font-size:1.9rem; font-weight:800; letter-spacing:-.03em; margin:.15rem 0 .2rem; color:#f8fbff; }
.cg-sub { color:#b4c2dd; font-size:.95rem; margin:0 0 1rem; max-width:820px; }
.cg-section { font-size:1.02rem; font-weight:700; color:#f0f6ff; margin:1.1rem 0 .55rem; }
.cg-muted { color:var(--muted); font-size:.85rem; }
.cg-card { border:1px solid var(--border); background:var(--panel); padding:.85rem 1rem; border-radius:12px; }
.cg-card-label { color:var(--muted); font-size:.74rem; font-weight:600; letter-spacing:.04em; text-transform:uppercase; }
.cg-card-value { color:#f8fbff; font-size:1.7rem; font-weight:800; margin-top:.15rem; line-height:1.1; }
.cg-card-sub { color:var(--muted); font-size:.78rem; margin-top:.2rem; }
.cg-badge { display:inline-block; padding:.12rem .55rem; border-radius:999px; font-size:.72rem; font-weight:700; letter-spacing:.02em; border:1px solid; margin-right:.35rem; }
.cg-b-Critical { color:#fecaca; background:rgba(239,68,68,.16); border-color:rgba(239,68,68,.55); }
.cg-b-High { color:#fed7aa; background:rgba(249,115,22,.16); border-color:rgba(249,115,22,.55); }
.cg-b-Medium { color:#fef08a; background:rgba(234,179,8,.14); border-color:rgba(234,179,8,.5); }
.cg-b-Low { color:#bfdbfe; background:rgba(96,165,250,.14); border-color:rgba(96,165,250,.5); }
.cg-b-Informational { color:#cbd5e1; background:rgba(148,163,184,.12); border-color:rgba(148,163,184,.4); }
.cg-b-neutral { color:#cbd5e1; background:rgba(148,163,184,.08); border-color:var(--border); }
.cg-b-ai { color:#e9d5ff; background:rgba(168,85,247,.16); border-color:rgba(168,85,247,.5); }
.cg-b-ok { color:#bbf7d0; background:rgba(34,197,94,.13); border-color:rgba(34,197,94,.45); }
.cg-step { border-left:3px solid var(--accent); padding:.1rem 0 .1rem .8rem; margin:.7rem 0 .25rem; font-weight:700; color:#f1f5ff; font-size:.95rem; }
.cg-step span { color:var(--accent); font-family:'DM Mono',monospace; margin-right:.4rem; }
.cg-callout { border:1px solid var(--border); background:var(--panel2); border-radius:10px; padding:.7rem .9rem; font-size:.88rem; color:#c9d6ee; }
.cg-callout.ai { border-color:rgba(168,85,247,.5); background:rgba(168,85,247,.07); }
.cg-callout.warn { border-color:rgba(234,179,8,.5); background:rgba(234,179,8,.07); }
.cg-empty { text-align:center; border:1px dashed var(--border); border-radius:14px; padding:2.2rem 1rem; color:var(--muted); background:rgba(17,27,48,.5); }
.cg-empty b { color:#e6edf9; font-size:1.05rem; display:block; margin-bottom:.35rem; }
.cg-codewrap { border:1px solid var(--border); border-radius:10px; overflow-x:auto; background:#0a0f1c; }
.cg-codewrap { padding:.5rem 0; font-family:'DM Mono',ui-monospace,monospace; font-size:.82rem; line-height:1.55; }
.cg-line { display:flex; white-space:pre; padding:0 .8rem 0 0; }
.cg-line.cg-hit { background:#4a2631; }
.cg-no { flex:0 0 3rem; text-align:right; padding-right:.9rem; color:#64748b; user-select:none; }
.cg-src { flex:1; }
.cg-codewrap pre { margin:0; font-family:'DM Mono',monospace; font-size:.82rem; line-height:1.55; background:transparent !important; }
.cg-diff { border:1px solid var(--border); border-radius:10px; overflow:auto; max-height:560px; background:#0a0f1c; }
.cg-diff table { border-collapse:collapse; width:100%; table-layout:fixed; font-family:'DM Mono',monospace; font-size:.78rem; }
.cg-diff th { position:sticky; top:0; background:#162239; color:#cbd5e1; text-align:left; padding:.35rem .5rem; z-index:1; font-family:'Inter',sans-serif; font-size:.75rem; }
.cg-diff td.n { width:2.8rem; color:#64748b; text-align:right; padding:0 .4rem; user-select:none; vertical-align:top; }
.cg-diff td.c { width:calc(50% - 2.8rem); padding:0 .4rem; vertical-align:top; }
.cg-diff pre { margin:0; white-space:pre-wrap; word-break:break-word; color:#dbe5f7; background:transparent; font-family:inherit; font-size:inherit; }
.cg-diff .del { background:rgba(239,68,68,.14); } .cg-diff .add { background:rgba(34,197,94,.14); } .cg-diff .empty { background:rgba(148,163,184,.05); }
.cg-diff tr.gap td { color:#64748b; text-align:center; background:#0e1627; font-style:italic; padding:.2rem; }
.cg-diff-empty { padding:1rem; color:var(--muted); }
div.stButton > button, div.stDownloadButton > button { border-radius:9px; font-weight:600; min-height:2.6rem; }
div.stButton > button[kind="primary"] { background:linear-gradient(100deg,#4f67ed,#6d57e0); color:#fff; border:0; }
[data-testid="stTextArea"] textarea { background:#080e1c; font-family:'DM Mono',monospace; font-size:.85rem; line-height:1.5; }
[data-testid="stFileUploader"] section { border:1px dashed #344568; background:rgba(16,25,43,.5); }
.stTabs [data-baseweb="tab-list"] { gap:.25rem; border-bottom:1px solid var(--border); }
.stTabs [data-baseweb="tab"] { padding:.55rem .9rem; }
@media (max-width: 768px) {
  .block-container { padding-left:.8rem; padding-right:.8rem; padding-top:1rem; }
  .cg-title { font-size:1.5rem; } .cg-card-value { font-size:1.35rem; }
  .cg-diff td.c { width:auto; } .cg-diff table { table-layout:auto; min-width:640px; }
}
</style>
"""
