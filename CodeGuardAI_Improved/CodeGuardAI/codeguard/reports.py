"""CSV, JSON and PDF reports built from a scan dictionary (``ScanResult.to_dict()``).

Everything in a report comes from the scan itself: no invented findings or
statistics. Evidence and AI text are redacted a second time on export.
"""
from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List, Optional, Sequence
from xml.sax.saxutils import escape

from .models import SEVERITIES, severity_counts
from .redact import redact_text

CSV_COLUMNS = [
    "finding_id", "rule_id", "title", "severity", "confidence", "status", "category", "source", "file", "line",
    "evidence", "explanation", "consequence", "recommendation", "references", "also_reported_by",
]


def _csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection (cells that start with = + - @)."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def _selected(scan: Dict[str, Any], findings: Optional[Sequence[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return list(findings) if findings is not None else list(scan.get("findings", []))


def to_csv(scan: Dict[str, Any], findings: Optional[Sequence[Dict[str, Any]]] = None) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for f in _selected(scan, findings):
        writer.writerow({
            "finding_id": f.get("id"), "rule_id": f.get("rule_id"), "title": _csv_safe(f.get("title")), "severity": f.get("severity"),
            "confidence": f.get("confidence"), "status": f.get("status"), "category": f.get("category"), "source": f.get("source"),
            "file": _csv_safe(f.get("file")), "line": f.get("line"), "evidence": _csv_safe(redact_text(f.get("evidence", ""))),
            "explanation": _csv_safe(f.get("explanation")), "consequence": _csv_safe(f.get("consequence")),
            "recommendation": _csv_safe(f.get("recommendation")), "references": " | ".join(f.get("references") or []),
            "also_reported_by": ", ".join(f.get("corroborated_by") or []),
        })
    return buffer.getvalue()


def _clean_ai(ai: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not ai:
        return None
    clean = dict(ai)
    clean["text"] = redact_text(clean.get("text", ""))
    clean["ai_generated"] = True
    return clean


def to_json(scan: Dict[str, Any], findings: Optional[Sequence[Dict[str, Any]]] = None) -> str:
    chosen = _selected(scan, findings)
    payload = {
        "report": {"generator": "CodeGuard AI", "version": scan.get("codeguard_version", ""), "schema_version": 1},
        "scan": {k: scan.get(k) for k in ("scan_id", "created_at", "name", "mode", "duration_s")},
        "tools": scan.get("tools", []),
        "files": scan.get("files", []),
        "summary": {"total": len(chosen), "by_severity": severity_counts(chosen), "suppressed_by_comment": scan.get("suppressed", 0),
                    "filtered": findings is not None},
        "findings": [{**f, "evidence": redact_text(f.get("evidence", ""))} for f in chosen],
        "skipped": scan.get("skipped", []),
        "limitations": scan.get("limitations", []),
        "ai_review": _clean_ai(scan.get("ai_review")),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------- PDF
_SEV_COLORS = {"Critical": "#b91c1c", "High": "#c2410c", "Medium": "#a16207", "Low": "#1d4ed8", "Informational": "#475569"}


def _latin(text: Any) -> str:
    """Core PDF fonts are Latin-1; replace anything else instead of drawing boxes."""
    return str(text or "").encode("latin-1", "replace").decode("latin-1")


def _p(text: Any) -> str:
    return escape(_latin(text))


def to_pdf(scan: Dict[str, Any], findings: Optional[Sequence[Dict[str, Any]]] = None, max_details: int = 150) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, XPreformatted

    chosen = _selected(scan, findings)
    counts = severity_counts(chosen)
    styles = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=styles["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#475569"))
    h1 = ParagraphStyle("h1", parent=styles["Title"], fontSize=20, textColor=colors.HexColor("#1e293b"), alignment=0)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=13, textColor=colors.HexColor("#1e293b"), spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=10.5, spaceBefore=8, spaceAfter=2)
    code = ParagraphStyle("c", parent=styles["Code"], fontSize=7.5, leading=9.5, backColor=colors.HexColor("#f1f5f9"), borderPadding=3)

    out = io.BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"CodeGuard AI report - {_latin(scan.get('name', ''))}", author="CodeGuard AI")
    story: List[Any] = [Paragraph("CodeGuard AI - Security Analysis Report", h1)]

    tools = ", ".join(f"{t['name']} {t.get('version', '')}".strip() + ("" if t.get("ran") else " (did not run)") for t in scan.get("tools", [])) or "-"
    meta = [
        ["Project / file", _p(scan.get("name", ""))], ["Scan type", "Project scan" if scan.get("mode") == "project" else "Single-file scan"],
        ["Scan date (UTC)", _p(scan.get("created_at", ""))], ["Files analyzed", str(len(scan.get("files", [])))],
        ["Tools used", _p(tools)], ["Total findings", f"{len(chosen)}" + (" (filtered view)" if findings is not None else "")],
    ]
    table = Table([[Paragraph(f"<b>{a}</b>", body), Paragraph(b, body)] for a, b in meta], colWidths=[38 * mm, 140 * mm])
    table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1"))]))
    story += [table, Paragraph("Severity distribution", h2)]
    dist = Table([SEVERITIES, [str(counts[s]) for s in SEVERITIES]], colWidths=[35.6 * mm] * 5)
    style = [("ALIGN", (0, 0), (-1, -1), "CENTER"), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")), ("FONTSIZE", (0, 0), (-1, -1), 9)]
    for i, name in enumerate(SEVERITIES):
        style += [("BACKGROUND", (i, 0), (i, 0), colors.HexColor(_SEV_COLORS[name])), ("TEXTCOLOR", (i, 0), (i, 0), colors.white)]
    dist.setStyle(TableStyle(style))
    story.append(dist)

    story.append(Paragraph("Findings overview", h2))
    if not chosen:
        story.append(Paragraph("No findings were reported by the tools that ran. This does not prove the code is secure.", body))
    else:
        rows = [[Paragraph(f"<b>{h}</b>", small) for h in ("ID", "Severity", "Conf.", "Rule", "Location", "Title")]]
        for f in chosen:
            rows.append([Paragraph(_p(f.get("id")), small), Paragraph(f"<font color='{_SEV_COLORS.get(f['severity'], '#000')}'><b>{_p(f['severity'])}</b></font>", small),
                         Paragraph(_p(f["confidence"]), small), Paragraph(_p(f["rule_id"]), small),
                         Paragraph(_p(f"{f['file']}:{f['line']}"), small), Paragraph(_p(f["title"]), small)])
        overview = Table(rows, colWidths=[27 * mm, 25 * mm, 17 * mm, 13 * mm, 40 * mm, 56 * mm], repeatRows=1)
        overview.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                                      ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(overview)

        story.append(Paragraph("Finding details and recommended fixes", h2))
        for f in chosen[:max_details]:
            block = [Paragraph(f"<font color='{_SEV_COLORS.get(f['severity'], '#000')}'>[{_p(f['severity'])}]</font> {_p(f['title'])}", h3),
                     Paragraph(_p(f"{f['id']} | {f['rule_id']} | {f['source']} | {f['file']}:{f['line']} | confidence {f['confidence']} | {f.get('status', '')} | {f['category']}"), small)]
            if f.get("evidence"):
                block.append(XPreformatted(escape(_latin(redact_text(f["evidence"]))[:600]), code))
            if f.get("detail"):
                block.append(Paragraph(f"<b>Context:</b> {_p(f['detail'])}", body))
            for label, key in (("Why it matters", "explanation"), ("Potential consequence", "consequence"), ("Recommended fix", "recommendation")):
                if f.get(key):
                    block.append(Paragraph(f"<b>{label}:</b> {_p(f[key])}", body))
            if f.get("corroborated_by"):
                block.append(Paragraph(f"<b>Also reported by:</b> {_p(', '.join(f['corroborated_by']))}", small))
            story.append(KeepTogether(block))
        if len(chosen) > max_details:
            story.append(Paragraph(f"{len(chosen) - max_details} more findings are listed in the overview table and in the CSV/JSON exports.", small))

    ai = _clean_ai(scan.get("ai_review"))
    if ai:
        story += [Paragraph("AI review summary (Gemini)", h2),
                  Paragraph(_p(f"AI-generated content, not verified by static analysis. Model: {ai.get('model', '?')}. Review before acting."), small)]
        for line in ai.get("text", "").splitlines():
            if not line.strip() or line.strip().startswith("```"):
                continue
            if line.startswith("#"):
                story.append(Paragraph(f"<b>{_p(line.lstrip('# '))}</b>", body))
            else:
                story.append(Paragraph(_p(line), body))

    story.append(Paragraph("Analysis limitations", h2))
    for item in scan.get("limitations", []):
        story.append(Paragraph("&bull; " + _p(item), body))
    if scan.get("skipped"):
        story.append(Paragraph("Skipped items", h3))
        for s in scan["skipped"]:
            story.append(Paragraph(f"&bull; {_p(s.get('file'))}: {_p(s.get('reason'))}", small))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(16 * mm, 9 * mm, "CodeGuard AI - static analysis guidance, not a guarantee of security")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
