"""Runs the custom CodeGuard rules over one source file."""
from __future__ import annotations

import ast
import io
import re
import tokenize
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .context import Context
from .models import Finding, assign_ids
from .redact import redact_text
from .rules import REGISTRY, Rule

_IGNORE = re.compile(r"#\s*(?:codeguard:\s*ignore(?:\[([^\]]*)\])?|nosec\b(?:\s*:?\s*([\w,\s]*))?)", re.I)


def suppression_map(source: str) -> Dict[int, Optional[Set[str]]]:
    """line -> None (suppress everything) or a set of rule IDs, from real comments only."""
    result: Dict[int, Optional[Set[str]]] = {}
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type != tokenize.COMMENT:
                continue
            match = _IGNORE.search(tok.string)
            if not match:
                continue
            ids = (match.group(1) or match.group(2) or "").replace(" ", "")
            wanted = {part.upper() for part in ids.split(",") if part}
            result[tok.start[0]] = wanted or None
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return result


def _is_suppressed(finding: Finding, suppress: Dict[int, Optional[Set[str]]]) -> bool:
    for line in range(finding.line, (finding.end_line or finding.line) + 1):
        if line in suppress:
            wanted = suppress[line]
            if wanted is None or finding.rule_id in wanted:
                return True
    return False


def analyze_source(
    source: str,
    filename: str = "<input>",
    rules: Optional[Iterable[Rule]] = None,
    disabled: Optional[Set[str]] = None,
) -> Tuple[List[Finding], Dict[str, object]]:
    """Return (findings, info). ``info`` has parse errors and suppressed counts."""
    info: Dict[str, object] = {"parse_error": None, "suppressed": 0, "rules_run": 0, "secrets": []}
    try:
        ctx = Context(source, filename)
    except SyntaxError as exc:
        info["parse_error"] = {"line": exc.lineno or 1, "message": exc.msg}
        line = exc.lineno or 1
        lines = source.splitlines()
        evidence = redact_text(lines[line - 1].strip()) if 0 < line <= len(lines) else ""
        finding = Finding(
            rule_id="CG000", title="Python syntax error", severity="Medium", confidence="High", category="Parse Error",
            source="CodeGuard", file=filename, line=line, evidence=evidence, status="Confirmed",
            explanation=f"Python could not parse this file ({exc.msg}), so CodeGuard's AST rules were skipped for it.",
            consequence="Security checks that need the code structure cannot run on this file; other tools may report partial results.",
            recommendation="Fix the syntax error and scan again. Python 2 code must be ported to Python 3 to be analyzed.",
            references=["https://docs.python.org/3/tutorial/errors.html#syntax-errors"],
        )
        return [finding], info
    except (ValueError, RecursionError, MemoryError) as exc:  # NUL bytes, absurd nesting
        info["parse_error"] = {"line": 1, "message": str(exc)}
        return [Finding(rule_id="CG000", title="File could not be parsed", severity="Low", confidence="High",
                        category="Parse Error", source="CodeGuard", file=filename, line=1, status="Confirmed",
                        explanation=f"The file could not be analyzed: {exc}", recommendation="Check that the file is valid Python source.")], info

    suppress = suppression_map(source)
    findings: List[Finding] = []
    selected = [r for r in (rules if rules is not None else REGISTRY) if r.id not in (disabled or set())]
    info["rules_run"] = len(selected)
    for rule in selected:
        if rule.skip_in_tests and ctx.is_test_file:
            continue
        try:
            hits = list(rule.check(ctx, rule))
        except Exception as exc:  # a buggy rule must never take down the scan
            info.setdefault("rule_errors", []).append(f"{rule.id}: {type(exc).__name__}")
            continue
        for hit in hits:
            if not hit.line:
                continue
            evidence = ctx.snippet(hit.line, hit.end_line)
            detail = hit.detail
            for secret in hit.redact:
                if secret:
                    info["secrets"].append(secret)  # type: ignore[union-attr]
                    evidence = evidence.replace(secret, "<REDACTED>")
                    detail = detail.replace(secret, "<REDACTED>")
            ctx.flagged[hit.line].add(rule.id)
            finding = Finding(
                rule_id=rule.id,
                title=hit.title or rule.name,
                severity=hit.severity or rule.severity,
                confidence=hit.confidence or rule.confidence,
                category=rule.category,
                source="CodeGuard",
                file=filename,
                line=hit.line,
                end_line=hit.end_line,
                evidence=evidence,
                explanation=rule.why,
                consequence=rule.consequence,
                recommendation=rule.recommendation,
                references=list(rule.references),
                vulnerable_example=rule.vulnerable_example,
                safe_example=rule.safe_example,
                status=hit.status,
                detail=redact_text(detail),
                related_lines=list(hit.related_lines),
                suggested_fix=hit.suggested_fix,
            )
            if _is_suppressed(finding, suppress):
                info["suppressed"] = int(info["suppressed"]) + 1
                continue
            findings.append(finding)
    # Exact duplicates (same rule, same line, same title) can arise when a rule visits a node twice.
    seen: Set[Tuple[str, int, str]] = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.line, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique, info


def equivalents_index(rules: Optional[Iterable[Rule]] = None) -> Dict[str, Set[str]]:
    """External tool rule ID -> the CodeGuard rules that cover the same issue."""
    index: Dict[str, Set[str]] = {}
    for rule in rules if rules is not None else REGISTRY:
        for ext in rule.equivalents:
            index.setdefault(ext, set()).add(rule.id)
    return index
