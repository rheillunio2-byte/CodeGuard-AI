"""Original-vs-suggested code comparison (unified and side-by-side views)."""
from __future__ import annotations

import difflib
import html
from typing import Dict, List, Tuple

MAX_ROWS = 1500


def unified_diff(original: str, revised: str, name: str = "code.py") -> str:
    lines = difflib.unified_diff(
        original.splitlines(keepends=True), revised.splitlines(keepends=True),
        fromfile=f"a/{name} (original)", tofile=f"b/{name} (suggested)", n=3,
    )
    text = "".join(lines)
    return text if text.endswith("\n") or not text else text + "\n"


def diff_stats(original: str, revised: str) -> Dict[str, int]:
    added = removed = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, original.splitlines(), revised.splitlines(), autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed += i2 - i1
        if tag in ("replace", "insert"):
            added += j2 - j1
    return {"added": added, "removed": removed}


def _cell(number, text, kind) -> str:
    num = "" if number is None else str(number)
    return f"<td class='n {kind}'>{num}</td><td class='c {kind}'><pre>{html.escape(text or '')}</pre></td>"


def side_by_side_rows(original: str, revised: str, context: int = 3) -> List[Tuple]:
    a, b = original.splitlines(), revised.splitlines()
    rows: List[Tuple] = []
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            span = list(range(i2 - i1))
            if len(span) > 2 * context + 1:
                head, tail = span[:context], span[-context:]
                for k in head:
                    rows.append((i1 + k + 1, a[i1 + k], j1 + k + 1, b[j1 + k], "eq"))
                rows.append((None, f"… {len(span) - 2 * context} unchanged lines …", None, "", "gap"))
                for k in tail:
                    rows.append((i1 + k + 1, a[i1 + k], j1 + k + 1, b[j1 + k], "eq"))
            else:
                for k in span:
                    rows.append((i1 + k + 1, a[i1 + k], j1 + k + 1, b[j1 + k], "eq"))
        else:
            left, right = a[i1:i2], b[j1:j2]
            for k in range(max(len(left), len(right))):
                li = i1 + k + 1 if k < len(left) else None
                rj = j1 + k + 1 if k < len(right) else None
                rows.append((li, left[k] if k < len(left) else None, rj, right[k] if k < len(right) else None,
                             "chg" if (k < len(left) and k < len(right)) else ("del" if k < len(left) else "add")))
    return rows


def side_by_side_html(original: str, revised: str, context: int = 3) -> str:
    """HTML table (all text escaped). Safe to render with unsafe_allow_html."""
    rows = side_by_side_rows(original, revised, context)
    if not any(r[4] != "eq" and r[4] != "gap" for r in rows):
        return "<div class='cg-diff-empty'>No differences.</div>"
    out = ["<div class='cg-diff'><table><thead><tr><th></th><th>Original</th><th></th><th>Suggested</th></tr></thead><tbody>"]
    for ln, ltext, rn, rtext, kind in rows[:MAX_ROWS]:
        if kind == "gap":
            out.append(f"<tr class='gap'><td></td><td colspan='3'>{html.escape(ltext)}</td></tr>")
            continue
        lkind = {"eq": "eq", "chg": "del", "del": "del", "add": "empty"}[kind]
        rkind = {"eq": "eq", "chg": "add", "del": "empty", "add": "add"}[kind]
        out.append("<tr>" + _cell(ln, ltext, lkind) + _cell(rn, rtext, rkind) + "</tr>")
    if len(rows) > MAX_ROWS:
        out.append(f"<tr class='gap'><td></td><td colspan='3'>… {len(rows) - MAX_ROWS} more rows not shown; use the unified diff or download …</td></tr>")
    out.append("</tbody></table></div>")
    return "".join(out)
