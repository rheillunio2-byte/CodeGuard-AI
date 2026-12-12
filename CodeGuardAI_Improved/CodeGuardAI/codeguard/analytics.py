"""Aggregation and filtering over real scan data (no placeholder numbers)."""
from __future__ import annotations

from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .models import SEVERITIES, SEVERITY_RANK


def aggregate(scans: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    by_sev: Counter = Counter()
    by_cat: Counter = Counter()
    by_tool: Counter = Counter()
    rules: Counter = Counter()
    titles: Dict[str, str] = {}
    trend: List[Dict[str, Any]] = []
    total = 0
    for scan in sorted(scans, key=lambda s: s["created_at"]):
        findings = scan.get("findings", [])
        total += len(findings)
        crit_high = 0
        for f in findings:
            by_sev[f["severity"]] += 1
            by_cat[f["category"]] += 1
            by_tool[f["source"]] += 1
            rules[(f["rule_id"], f["source"])] += 1
            titles.setdefault(f["rule_id"], f["title"])
            crit_high += f["severity"] in ("Critical", "High")
        trend.append({"scan": scan.get("name", "") or scan["scan_id"], "date": scan["created_at"], "total": len(findings), "critical_high": crit_high})
    return {
        "total_scans": len(scans), "total_findings": total,
        "by_severity": {s: by_sev.get(s, 0) for s in SEVERITIES},
        "by_category": dict(by_cat.most_common()), "by_tool": dict(by_tool.most_common()),
        "top_rules": [{"rule_id": r, "source": src, "title": titles.get(r, r), "count": c} for (r, src), c in rules.most_common(10)],
        "trend": trend,
    }


def filter_findings(
    findings: Iterable[Dict[str, Any]],
    severities: Optional[Sequence[str]] = None,
    categories: Optional[Sequence[str]] = None,
    sources: Optional[Sequence[str]] = None,
    files: Optional[Sequence[str]] = None,
    rules: Optional[Sequence[str]] = None,
    confidences: Optional[Sequence[str]] = None,
    text: str = "",
) -> List[Dict[str, Any]]:
    """Empty/None filter = no restriction."""
    needle = text.strip().lower()
    out = []
    for f in findings:
        if severities and f["severity"] not in severities:
            continue
        if categories and f["category"] not in categories:
            continue
        if sources and f["source"] not in sources:
            continue
        if files and f["file"] not in files:
            continue
        if rules and f["rule_id"] not in rules:
            continue
        if confidences and f["confidence"] not in confidences:
            continue
        if needle and needle not in " ".join(str(f.get(k, "")) for k in ("title", "rule_id", "file", "evidence", "id")).lower():
            continue
        out.append(f)
    return sorted(out, key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["file"], f["line"]))
