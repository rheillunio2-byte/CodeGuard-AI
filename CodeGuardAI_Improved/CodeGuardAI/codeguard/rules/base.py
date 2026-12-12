"""Rule definition and registry.

Adding a rule = write one small function and decorate it with ``@rule(...)``.
Every rule carries its own ``positive`` (must trigger) and ``negative`` (must
not trigger) snippets; ``tests/test_rules.py`` runs them automatically, so a
new rule is tested the moment it is registered.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from ..context import TAINT_NONE, TAINT_PARAM, TAINT_SOURCE, Context


@dataclass
class Hit:
    """What a rule's detection logic returns for one location."""

    line: int
    end_line: Optional[int] = None
    severity: Optional[str] = None
    confidence: Optional[str] = None
    status: str = "Possible"
    detail: str = ""
    title: Optional[str] = None
    suggested_fix: Optional[Dict[str, str]] = None
    related_lines: Tuple[int, ...] = ()
    redact: Tuple[str, ...] = ()  # exact literals to mask in evidence/detail


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity: str
    confidence: str
    category: str
    recommendation: str
    why: str
    consequence: str
    vulnerable_example: str
    safe_example: str
    check: Callable[[Context, "Rule"], Iterable[Hit]]
    references: Tuple[str, ...] = ()
    equivalents: Tuple[str, ...] = ()  # Bandit/Ruff IDs reporting the same issue
    positive: Tuple[str, ...] = ()
    negative: Tuple[str, ...] = ()
    skip_in_tests: bool = False


REGISTRY: List[Rule] = []


def rule(**meta) -> Callable:
    def decorator(func: Callable[[Context, Rule], Iterable[Hit]]) -> Callable:
        new = Rule(check=func, **meta)
        if any(r.id == new.id for r in REGISTRY):
            raise ValueError(f"Duplicate rule id {new.id}")
        REGISTRY.append(new)
        return func

    return decorator


def hit_for(node: ast.AST, **kwargs) -> Hit:
    return Hit(line=node.lineno, end_line=getattr(node, "end_lineno", None), **kwargs)


# --------------------------------------------------------------- severity helper
def graded(ctx: Context, expr: Optional[ast.AST], at: ast.AST, base: str = "High", noun: str = "argument"):
    """Grade a dangerous sink by where its input comes from.

    Returns ``(severity, confidence, status, detail)``.
    """
    level = ctx.taint_of(expr, at) if expr is not None else TAINT_NONE
    dynamic = expr is not None and not ctx.is_safe_value(expr)
    if not dynamic:
        return "Low", "High", "Possible", f"The {noun} is a fixed literal, so this is a bad-practice risk rather than an exploitable flaw."
    if level == TAINT_SOURCE:
        sev = "Critical" if base in ("High", "Critical") else "High"
        return sev, "High", "Confirmed", f"The {noun} is built from untrusted input (input(), sys.argv, request data or stdin)."
    if level == TAINT_PARAM:
        return base, "Medium", "Possible", f"The {noun} comes from a function parameter or environment value; callers may pass untrusted data."
    return base, "Low", "Possible", f"The {noun} is not a literal, but CodeGuard could not trace where it comes from."
