"""Core data model shared by the analyzer, reports, history and UI."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
CONFIDENCES = ["High", "Medium", "Low"]
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}
CONFIDENCE_RANK = {name: index for index, name in enumerate(CONFIDENCES)}

# Legacy spelling used by the first version of CodeGuard.
_SEVERITY_ALIASES = {"info": "Informational", "informational": "Informational"}


def normalize_severity(value: str) -> str:
    text = str(value or "").strip()
    alias = _SEVERITY_ALIASES.get(text.lower())
    if alias:
        return alias
    title = text.title()
    return title if title in SEVERITY_RANK else "Medium"


def normalize_confidence(value: str) -> str:
    title = str(value or "").strip().title()
    return title if title in CONFIDENCE_RANK else "Medium"


@dataclass
class Finding:
    """One analyzer observation, with everything needed to explain it."""

    rule_id: str
    title: str
    severity: str
    confidence: str
    category: str
    source: str  # "CodeGuard", "Bandit" or "Ruff"
    file: str
    line: int
    evidence: str = ""
    explanation: str = ""
    consequence: str = ""
    recommendation: str = ""
    references: List[str] = field(default_factory=list)
    vulnerable_example: str = ""
    safe_example: str = ""
    end_line: Optional[int] = None
    status: str = "Possible"  # "Confirmed" (direct evidence) or "Possible" (needs review)
    detail: str = ""  # context-specific note, e.g. "argument comes from input()"
    corroborated_by: List[str] = field(default_factory=list)
    related_lines: List[int] = field(default_factory=list)  # e.g. where a SQL string was built
    suggested_fix: Optional[Dict[str, str]] = None  # {"old": ..., "new": ...}
    id: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.confidence = normalize_confidence(self.confidence)
        if self.end_line is None or self.end_line < self.line:
            self.end_line = self.line

    # ``rule``/``message`` keep the first-generation result shape working.
    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["rule"] = self.rule_id
        data["message"] = self.explanation or self.title
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        names = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in names})

    def fingerprint(self) -> str:
        """Stable across line shifts: rule + file + normalised evidence."""
        norm = re.sub(r"\s+", " ", self.evidence or "").strip()
        raw = f"{self.rule_id}|{self.file}|{norm}"
        return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:10]


def assign_ids(findings: List[Finding]) -> None:
    """Give every finding a deterministic, unique ID (``CG-<hash>[-n]``)."""
    seen: Dict[str, int] = {}
    for item in findings:
        base = item.fingerprint()
        seen[base] = seen.get(base, 0) + 1
        item.id = f"CG-{base}" + ("" if seen[base] == 1 else f"-{seen[base]}")


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_RANK.get(f.severity, 9),
            CONFIDENCE_RANK.get(f.confidence, 9),
            f.file,
            f.line,
            f.rule_id,
        ),
    )


def severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    for item in findings:
        counts[normalize_severity(item.get("severity"))] += 1
    return counts
