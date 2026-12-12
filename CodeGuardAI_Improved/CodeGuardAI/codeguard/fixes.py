"""Deterministic, line-local fix suggestions attached to some findings.

Only tiny, behaviour-preserving-in-intent substitutions are offered (e.g.
``yaml.load`` -> ``yaml.safe_load``). The result is a *suggestion* shown in the
diff viewer; the original source is never modified.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Tuple

from .models import Finding


def apply_suggested_fixes(source: str, findings: Iterable[Finding], file: str) -> Tuple[str, List[str]]:
    """Return ``(revised_source, [finding ids applied])``."""
    lines = source.split("\n")
    applied: List[str] = []
    for f in findings:
        fix = f.suggested_fix
        if f.file != file or not fix or not fix.get("old"):
            continue
        for index in range(f.line - 1, min((f.end_line or f.line), len(lines))):
            if 0 <= index < len(lines) and fix["old"] in lines[index]:
                lines[index] = lines[index].replace(fix["old"], fix["new"], 1)
                applied.append(f.id)
                break
    return "\n".join(lines), applied
