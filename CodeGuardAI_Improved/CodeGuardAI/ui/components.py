"""Small reusable UI pieces. All user-derived text is HTML-escaped."""
from __future__ import annotations

import html
from typing import Any, Dict, List, Optional

import streamlit as st

from codeguard.redact import redact_text
from ui.styles import SEVERITY_COLORS, SEVERITY_ICONS

try:  # Pygments is listed in requirements, but degrade gracefully without it.
    from pygments import highlight
    from pygments.formatters import HtmlFormatter
    from pygments.lexers import PythonLexer
except ImportError:  # pragma: no cover
    highlight = None


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def badge(text: str, kind: Optional[str] = None) -> str:
    return f"<span class='cg-badge cg-b-{kind or text}'>{esc(text)}</span>"


def severity_badge(severity: str) -> str:
    return badge(severity, severity if severity in SEVERITY_COLORS else "neutral")


def metric(label: str, value: Any, sub: str = "") -> str:
    sub_html = f"<div class='cg-card-sub'>{esc(sub)}</div>" if sub else ""
    return f"<div class='cg-card'><div class='cg-card-label'>{esc(label)}</div><div class='cg-card-value'>{esc(value)}</div>{sub_html}</div>"


def metric_row(items: List[tuple]) -> None:
    for col, (label, value, *rest) in zip(st.columns(len(items)), items):
        col.markdown(metric(label, value, rest[0] if rest else ""), unsafe_allow_html=True)


def step(number: int, title: str) -> None:
    st.markdown(f"<div class='cg-step'><span>{number:02d}</span>{esc(title)}</div>", unsafe_allow_html=True)


def callout(text: str, kind: str = "") -> None:
    st.markdown(f"<div class='cg-callout {kind}'>{text}</div>", unsafe_allow_html=True)  # callers pass trusted markup


def empty_state(title: str, body: str) -> None:
    st.markdown(f"<div class='cg-empty'><b>{esc(title)}</b>{esc(body)}</div>", unsafe_allow_html=True)


def code_context_html(source: str, line: int, end_line: Optional[int] = None, before: int = 4, after: int = 4) -> str:
    """Syntax-highlighted excerpt with the flagged line(s) highlighted. Secrets are redacted."""
    lines = source.splitlines()
    end_line = end_line or line
    if not (0 < line <= len(lines)):
        return ""
    start, stop = max(1, line - before), min(len(lines), end_line + after)
    snippet = redact_text("\n".join(lines[start - 1:stop]))
    highlighted = [i - start + 1 for i in range(line, min(end_line, stop) + 1)]
    rows = []
    for i, text in enumerate(snippet.splitlines()):
        no = start + i
        if highlight is None:  # pragma: no cover
            code = esc(text)
        else:
            code = highlight(text, PythonLexer(), HtmlFormatter(noclasses=True, style="monokai", nowrap=True)).rstrip("\n")
        cls = "cg-line cg-hit" if no in highlighted else "cg-line"
        style = " style='background:#4a2631'" if no in highlighted else ""
        rows.append(f"<div class='{cls}'{style}><span class='cg-no'>{'&#9654; ' if no in highlighted else ''}{no}</span><span class='cg-src'>{code or '&nbsp;'}</span></div>")
    return "<div class='cg-codewrap'>" + "".join(rows) + "</div>"


def evidence_html(evidence: str) -> str:
    return f"<div class='cg-codewrap'><pre style='padding:.6rem .9rem'>{esc(evidence)}</pre></div>"


def severity_label(severity: str) -> str:
    return f"{SEVERITY_ICONS.get(severity, '')} {severity}"


def references_md(refs: List[str]) -> str:
    return "\n".join(f"- [{r}]({r})" for r in refs if str(r).startswith(("http://", "https://")))
