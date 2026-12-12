"""Public entry point of the static analyzer.

``analyze_code`` keeps the original single-snippet API (and result shape) so
existing callers keep working; ``scan_sources`` / ``scan_project`` in
``codeguard.scanner`` are the multi-file interfaces used by the app.
"""
from __future__ import annotations

from typing import Any, Dict

from codeguard.archive import MAX_FILE_CHARS
from codeguard.scanner import ScanOptions, ScanResult, scan_sources

MAX_CODE_CHARS = MAX_FILE_CHARS  # backwards compatible name


def analyze_code(code: str, run_security: bool = True, run_quality: bool = True, filename: str = "review_target.py") -> Dict[str, Any]:
    """Analyze one Python snippet.

    ``run_security`` toggles Bandit, ``run_quality`` toggles Ruff. CodeGuard's own
    AST rules always run. Returns ``{"findings", "tools_run", "tool_output"}``
    where findings are dictionaries (see ``codeguard.models.Finding``).
    """
    if not isinstance(code, str):
        raise TypeError("Code must be text.")
    if not code.strip():
        return {"findings": [], "tools_run": [], "tool_output": {"CodeGuard": "No code was supplied."}, "scan": None}
    if len(code) > MAX_CODE_CHARS:
        raise ValueError(f"Code is too large. Limit is {MAX_CODE_CHARS} characters.")
    result = scan_sources({filename: code}, name=filename, mode="single", options=ScanOptions(bandit=run_security, ruff=run_quality))
    return {
        "findings": [f.to_dict() for f in result.findings],
        "tools_run": result.tools_run,
        "tool_output": {t["name"]: t["message"] or "OK" for t in result.tools},
        "scan": result,
    }


def scan_code(code: str, filename: str = "pasted_code.py", options: ScanOptions | None = None) -> ScanResult:
    """Scan one snippet and return the full :class:`ScanResult`."""
    return scan_sources({filename: code}, name=filename, mode="single", options=options)
