"""Scan orchestration: custom rules + Bandit + Ruff, merged into one result."""
from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set

from . import __version__
from .archive import MAX_FILE_CHARS, MAX_PY_FILES
from .engine import analyze_source, equivalents_index
from .external import run_external_tools
from .models import Finding, assign_ids, severity_counts, sort_findings
from .rules import REGISTRY

LIMITATIONS = [
    "CodeGuard is a static analyzer: it reads source code and never runs it, so it cannot see runtime behavior, configuration, or data that only exists at runtime.",
    "Findings marked 'Possible' or with Low confidence are leads to review, not proof of a vulnerability. 'Confirmed' means the risky pattern is directly visible in the code.",
    "Untrusted-input tracking is simple: it follows assignments inside a function and a few well-known sources (input(), sys.argv, request.*). It does not follow data across functions, files or frameworks.",
    "Input validation or sanitization done in another function can make a reported issue harmless; sanitizers CodeGuard does not recognize are not credited.",
    "Only Python source is analyzed. Dependencies and their known vulnerabilities (CVEs), infrastructure files and secrets in non-Python files are not checked.",
    "No scanner finds every vulnerability. A clean result does not prove the code is secure.",
]
PROGRESS = Callable[[float, str], None]


@dataclass
class ScanOptions:
    custom_rules: bool = True
    bandit: bool = True
    ruff: bool = True
    disabled_rules: Set[str] = field(default_factory=set)


@dataclass
class ScanResult:
    scan_id: str
    created_at: str
    name: str
    mode: str  # "single" | "project"
    files: List[Dict[str, Any]]
    findings: List[Finding]
    tools: List[Dict[str, Any]]
    limitations: List[str]
    suppressed: int = 0
    skipped: List[Dict[str, str]] = field(default_factory=list)
    duration_s: float = 0.0
    ai_review: Optional[Dict[str, Any]] = None
    sources: Dict[str, str] = field(default_factory=dict)  # in memory only, never persisted
    secret_values: Set[str] = field(default_factory=set)  # exact detected secrets; in memory only, used to scrub AI text
    version: str = __version__

    @property
    def tools_run(self) -> List[str]:
        return [t["name"] for t in self.tools if t.get("ran")]

    def to_dict(self) -> Dict[str, Any]:
        """Serializable form (no source code)."""
        return {
            "schema_version": 1, "scan_id": self.scan_id, "created_at": self.created_at, "name": self.name, "mode": self.mode,
            "files": self.files, "tools": self.tools, "limitations": self.limitations, "suppressed": self.suppressed,
            "skipped": self.skipped, "duration_s": round(self.duration_s, 3), "ai_review": self.ai_review, "codeguard_version": self.version,
            "summary": {"total": len(self.findings), "by_severity": severity_counts([f.to_dict() for f in self.findings])},
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanResult":
        return cls(
            scan_id=data["scan_id"], created_at=data["created_at"], name=data.get("name", ""), mode=data.get("mode", "single"),
            files=data.get("files", []), findings=[Finding.from_dict(f) for f in data.get("findings", [])], tools=data.get("tools", []),
            limitations=data.get("limitations", LIMITATIONS), suppressed=data.get("suppressed", 0), skipped=data.get("skipped", []),
            duration_s=data.get("duration_s", 0.0), ai_review=data.get("ai_review"), version=data.get("codeguard_version", ""),
        )


def _overlaps(cg: Finding, ext: Finding) -> bool:
    lines = set(range(cg.line, (cg.end_line or cg.line) + 1)) | set(cg.related_lines)
    return any(n in lines for n in range(ext.line, (ext.end_line or ext.line) + 1))


# Bandit checks that are regex-based and known to over-report. When CodeGuard analysed
# the file's AST and its own rule did *not* fire, the Bandit finding is kept but
# downgraded so it does not read as a confirmed problem.
CROSS_CHECK = {"B608": "CG020"}


def merge_findings(custom: List[Finding], external: List[Finding], is_test: Callable[[str], bool], rules=None,
                   analyzed: Optional[Set[str]] = None) -> List[Finding]:
    """Combine findings, removing duplicates between tools.

    * A Bandit/Ruff finding that reports the same problem as a CodeGuard rule on
      the same lines is folded into the CodeGuard finding (``corroborated_by``).
    * Bandit B607 is folded into B603 on the same line.
    * Bandit B101 (assert) is dropped in test files, where asserts are expected.
    * Regex-based Bandit checks (B608) that CodeGuard's AST analysis does not confirm
      are downgraded to Low severity / Low confidence.
    """
    index = equivalents_index(rules)
    merged = list(custom)
    ext_seen: Dict[tuple, Finding] = {}
    for ext in external:
        if ext.rule_id == "B101" and is_test(ext.file):
            continue
        owner_rules = index.get(ext.rule_id, set())
        owner = next((c for c in custom if c.rule_id in owner_rules and c.file == ext.file and _overlaps(c, ext)), None) if owner_rules else None
        if owner:
            tag = f"{ext.source} {ext.rule_id}"
            if tag not in owner.corroborated_by:
                owner.corroborated_by.append(tag)
            continue
        if ext.rule_id == "B607" and (ext.file, ext.line, "B603") in ext_seen:
            ext_seen[(ext.file, ext.line, "B603")].corroborated_by.append("Bandit B607")
            continue
        key = (ext.file, ext.line, ext.rule_id)
        if key in ext_seen:
            continue
        if ext.rule_id in CROSS_CHECK and analyzed and ext.file in analyzed:
            ext.severity, ext.confidence = "Low", "Low"
            ext.detail = (ext.detail + " " if ext.detail else "") + (
                f"CodeGuard's AST analysis did not confirm this ({CROSS_CHECK[ext.rule_id]} did not fire): the interpolated values "
                "look like literals or numeric casts. Treat as a likely false positive after a quick review.")
        ext_seen[key] = ext
        merged.append(ext)
    return merged


def scan_sources(
    sources: Dict[str, str],
    name: str = "",
    mode: Optional[str] = None,
    options: Optional[ScanOptions] = None,
    skipped: Optional[List[Dict[str, str]]] = None,
    progress: Optional[PROGRESS] = None,
) -> ScanResult:
    """Scan ``{relative_path: source_text}``. Never executes the code."""
    options = options or ScanOptions()
    started = time.monotonic()
    mode = mode or ("single" if len(sources) <= 1 else "project")
    skipped = list(skipped or [])
    report = progress or (lambda fraction, message: None)

    if not isinstance(sources, dict):
        raise TypeError("sources must be a dict of file name to source text")
    for file_name, text in sources.items():
        if not isinstance(text, str):
            raise TypeError("Code must be text.")
        if len(text) > MAX_FILE_CHARS:
            raise ValueError(f"Code is too large. Limit is {MAX_FILE_CHARS:,} characters per file ({file_name}).")
    if len(sources) > MAX_PY_FILES:
        raise ValueError(f"Too many files. Limit is {MAX_PY_FILES}.")
    sources = {k: v for k, v in sources.items() if v.strip()}

    custom: List[Finding] = []
    file_records: List[Dict[str, Any]] = []
    suppressed = 0
    parse_failures = 0
    rule_errors: List[str] = []
    secret_values: Set[str] = set()
    total = max(len(sources), 1)
    disabled = set(options.disabled_rules)
    if options.custom_rules:
        for i, (file_name, text) in enumerate(sorted(sources.items())):
            report(0.05 + 0.5 * i / total, f"Analyzing {file_name}")
            found, info = analyze_source(text, file_name, disabled=disabled)
            custom.extend(found)
            suppressed += int(info.get("suppressed", 0))
            secret_values.update(info.get("secrets", []))
            if info.get("parse_error"):
                parse_failures += 1
            rule_errors.extend(f"{file_name}: {e}" for e in info.get("rule_errors", []))
    for file_name, text in sorted(sources.items()):
        file_records.append({
            "name": file_name, "lines": len(text.splitlines()), "chars": len(text),
            "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16],
        })

    tools: List[Dict[str, Any]] = []
    if options.custom_rules:
        tools.append({"name": "CodeGuard", "version": __version__, "ran": True, "available": True,
                      "message": f"{len([r for r in REGISTRY if r.id not in disabled])} AST rules" + (f"; {parse_failures} file(s) could not be parsed" if parse_failures else "") +
                      (f"; rule errors: {', '.join(rule_errors)}" if rule_errors else "")})
    report(0.6, "Running Bandit and Ruff" if (options.bandit or options.ruff) else "Finishing")
    external: List[Finding] = []
    results = run_external_tools(sources, options.bandit, options.ruff)
    for tool_name, wanted in (("Bandit", options.bandit), ("Ruff", options.ruff)):
        if not wanted:
            continue
        res = results.get(tool_name)
        if res is None:
            tools.append({"name": tool_name, "version": "", "ran": False, "available": False, "message": "No code to scan."})
            continue
        external.extend(res.findings)
        tools.append({"name": tool_name, "version": res.version, "ran": res.ran, "available": res.available, "message": res.message})

    report(0.9, "Merging results")
    from .context import _TEST_FILE  # same test-file heuristic as the rules

    analyzed = {f for f in sources if not any(x.rule_id == "CG000" and x.file == f for x in custom)} if options.custom_rules else set()
    findings = merge_findings(custom, external, lambda f: bool(_TEST_FILE.search(f.replace("\\", "/"))), analyzed=analyzed)
    findings = sort_findings(findings)
    assign_ids(findings)
    if not sources:
        skipped.append({"file": "(input)", "reason": "No code was supplied."})

    limitations = list(LIMITATIONS)
    for tool in tools:
        if tool["name"] in ("Bandit", "Ruff") and not tool.get("ran"):
            limitations.insert(0, f"{tool['name']} did not run ({tool['message'] or 'unavailable'}), so its checks are missing from this result.")
    report(1.0, "Scan complete")
    return ScanResult(
        scan_id=uuid.uuid4().hex[:12], created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        name=name or (next(iter(sources)) if len(sources) == 1 else "project"), mode=mode, files=file_records, findings=findings,
        tools=tools, limitations=limitations, suppressed=suppressed, skipped=skipped, duration_s=time.monotonic() - started,
        sources=dict(sources), secret_values=secret_values,
    )
