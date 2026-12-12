"""Bandit and Ruff integration.

The tools are run as separate processes with fixed argument lists (never
through a shell) against a private temporary directory that only contains the
submitted ``.py`` files. They parse the files; they never import or run them.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from .external_kb import (BANDIT_CATEGORY, BANDIT_IMPORT_INFO, BANDIT_KB, RUFF_KB, RUFF_SEVERITY_DEFAULT)
from .models import Finding
from .redact import redact_text

BANDIT_SEVERITY = {"LOW": "Low", "MEDIUM": "Medium", "HIGH": "High"}
BANDIT_CONFIDENCE = {"LOW": "Low", "MEDIUM": "Medium", "HIGH": "High"}
RUFF_SELECT = "E4,E7,E9,F,B,PLE"


@dataclass
class ToolResult:
    name: str
    available: bool = False
    ran: bool = False
    version: str = ""
    findings: List[Finding] = field(default_factory=list)
    raw: str = ""
    message: str = ""  # human-readable status / error


def find_tool(name: str) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    sibling = Path(sys.executable).parent / name  # venv not activated
    if sibling.exists():
        return str(sibling)
    return None


def _run(command: List[str], cwd: str, timeout: int):
    env = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP"}}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False, env=env)  # noqa: S603


def _version(path: str) -> str:
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10, check=False).stdout  # noqa: S603
        match = re.search(r"\d+\.\d+(?:\.\d+)?", out)
        return match.group(0) if match else out.strip()[:20]
    except (OSError, subprocess.SubprocessError):
        return ""


def _rel(path: str, root: Path) -> str:
    p = Path(path)
    try:
        p = p if p.is_absolute() else (root / p)
        return p.resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return Path(path).as_posix().lstrip("./")


def _evidence(sources: Dict[str, str], file: str, line: int, end: Optional[int] = None) -> str:
    lines = sources.get(file, "").splitlines()
    if not (0 < line <= len(lines)):
        return ""
    last = min(end or line, line + 2, len(lines))
    chunk = lines[line - 1 : last]
    indent = min((len(x) - len(x.lstrip()) for x in chunk if x.strip()), default=0)
    return redact_text("\n".join(x[indent:] for x in chunk).strip())


# ---------------------------------------------------------------------- Bandit
def run_bandit(root: Path, sources: Dict[str, str], timeout: int = 60) -> ToolResult:
    result = ToolResult("Bandit")
    exe = find_tool("bandit")
    if not exe:
        result.message = "Bandit is not installed. Run `pip install -r requirements.txt` to enable it."
        return result
    result.available, result.version = True, _version(exe)
    try:
        proc = _run([exe, "-r", ".", "-f", "json", "-q"], str(root), timeout)
    except subprocess.TimeoutExpired:
        result.message = f"Bandit timed out after {timeout}s and was skipped."
        return result
    except OSError as exc:
        result.message = f"Bandit could not be started: {exc.__class__.__name__}"
        return result
    result.raw = proc.stdout
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        result.message = "Bandit returned output that could not be read."
        return result
    result.ran = True
    for item in data.get("results", []):
        result.findings.append(_bandit_finding(item, root, sources))
    skipped = [e.get("filename", "?") for e in data.get("errors", [])]
    if skipped:
        result.message = f"Bandit could not parse {len(skipped)} file(s) (syntax errors)."
    return result


def _bandit_finding(item: dict, root: Path, sources: Dict[str, str]) -> Finding:
    test_id = item.get("test_id", "B000")
    file = _rel(item.get("filename", ""), root)
    line = int(item.get("line_number") or 0)
    rng = item.get("line_range") or [line]
    kb = BANDIT_KB.get(test_id)
    severity = BANDIT_SEVERITY.get(str(item.get("issue_severity", "MEDIUM")).upper(), "Medium")
    confidence = BANDIT_CONFIDENCE.get(str(item.get("issue_confidence", "MEDIUM")).upper(), "Medium")
    category = BANDIT_CATEGORY.get(test_id, "Other")
    if test_id in BANDIT_IMPORT_INFO:
        category, severity = "Dependencies", "Informational"
    refs = [r for r in (item.get("more_info"), (item.get("issue_cwe") or {}).get("link")) if r]
    text = item.get("issue_text", "Security issue reported by Bandit.")
    if kb:
        title, category, sev_override, why, consequence, fix, vuln, safe = kb
        severity = sev_override or severity
        explanation, vulnerable, safe_example, recommendation = why, vuln, safe, fix
    else:
        title = text.split(".")[0][:90]
        explanation = f"Bandit reported: {text}"
        consequence = "Depends on how the flagged code is used. Review whether untrusted data can reach it."
        recommendation = "Read the linked Bandit documentation for this check and apply the recommended alternative."
        vulnerable = safe_example = ""
    return Finding(
        rule_id=test_id, title=title, severity=severity, confidence=confidence, category=category, source="Bandit",
        file=file, line=line, end_line=max(rng) if rng else line, evidence=_evidence(sources, file, line, max(rng) if rng else line),
        explanation=explanation, consequence=consequence, recommendation=recommendation, references=refs,
        vulnerable_example=vulnerable, safe_example=safe_example, detail=redact_text(text) if kb else "",
        status="Possible",
    )


# ------------------------------------------------------------------------ Ruff
def run_ruff(root: Path, sources: Dict[str, str], timeout: int = 60) -> ToolResult:
    result = ToolResult("Ruff")
    exe = find_tool("ruff")
    if not exe:
        result.message = "Ruff is not installed. Run `pip install -r requirements.txt` to enable it."
        return result
    result.available, result.version = True, _version(exe)
    command = [exe, "check", "--isolated", "--no-cache", "--select", RUFF_SELECT, "--output-format", "json", "."]
    try:
        proc = _run(command, str(root), timeout)
    except subprocess.TimeoutExpired:
        result.message = f"Ruff timed out after {timeout}s and was skipped."
        return result
    except OSError as exc:
        result.message = f"Ruff could not be started: {exc.__class__.__name__}"
        return result
    result.raw = proc.stdout
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        result.message = "Ruff returned output that could not be read."
        return result
    result.ran = True
    for item in data:
        finding = _ruff_finding(item, root, sources)
        if finding:
            result.findings.append(finding)
    return result


def _ruff_finding(item: dict, root: Path, sources: Dict[str, str]) -> Optional[Finding]:
    code = item.get("code")
    if not code or code == "invalid-syntax" or str(code).startswith("E9"):
        return None  # syntax problems are reported once, as CG000
    loc = item.get("location") or {}
    end = item.get("end_location") or {}
    line = int(loc.get("row") or 1)
    file = _rel(item.get("filename", ""), root)
    kb = RUFF_KB.get(code)
    fix = item.get("fix") or {}  # Ruff sends null when no automatic fix exists
    message = item.get("message", "Code-quality issue reported by Ruff.")
    if kb:
        severity, title, why, consequence, recommendation = kb
    else:
        severity = "Medium" if str(code).startswith("PLE") else RUFF_SEVERITY_DEFAULT
        title, why = message.rstrip(".")[:90], f"Ruff reported: {message}"
        consequence = "Lint findings usually point to readability problems or latent bugs rather than direct vulnerabilities."
        recommendation = fix.get("message") or "Follow the linked Ruff rule documentation to fix or intentionally ignore this."
    return Finding(
        rule_id=str(code), title=title, severity=severity, confidence="High", category="Code Quality", source="Ruff",
        file=file, line=line, end_line=int(end.get("row") or line), evidence=_evidence(sources, file, line, int(end.get("row") or line)),
        explanation=why, consequence=consequence, recommendation=recommendation,
        references=[u for u in [item.get("url")] if u], detail=redact_text(message), status="Confirmed",
    )


def run_external_tools(sources: Dict[str, str], bandit: bool, ruff: bool) -> Dict[str, ToolResult]:
    """Write ``sources`` into a private temp directory and run the requested tools on it."""
    results: Dict[str, ToolResult] = {}
    if not (bandit or ruff) or not sources:
        return results
    with tempfile.TemporaryDirectory(prefix="codeguard_") as folder:
        root = Path(folder).resolve()
        for name, text in sources.items():
            target = (root / name).resolve()
            if root not in target.parents:  # defence in depth; names are validated earlier
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", errors="replace")
        timeout = int(min(120, 30 + 0.3 * len(sources)))
        if bandit:
            results["Bandit"] = run_bandit(root, sources, timeout)
        if ruff:
            results["Ruff"] = run_ruff(root, sources, timeout)
    return results
