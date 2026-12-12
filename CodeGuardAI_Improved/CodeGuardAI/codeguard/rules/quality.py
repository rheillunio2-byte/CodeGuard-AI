"""Code-quality rules that Ruff does not cover (CG070-CG073).

Unused variables/imports and common Python mistakes are left to Ruff
(F841, F401, B006, ...), see ``codeguard/external.py``.
"""
from __future__ import annotations

import ast
import re

from .base import Hit, hit_for, rule

BODY_FIELDS = ("body", "orelse", "finalbody")
NORETURN_CALLS = {"sys.exit", "exit", "quit", "os._exit", "os.abort"}
VALIDATION_WORDS = re.compile(r"\b(valid|auth|permission|allowed|admin|role|login|authori[sz]|forbidden|access|privilege|sanitiz|safe)\w*", re.I)


def _swallows(body) -> bool:
    return all(
        isinstance(s, (ast.Pass, ast.Continue)) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis)
        for s in body
    )


@rule(
    id="CG070", name="Bare except clause", category="Code Quality", severity="Low", confidence="High",
    description="`except:` without an exception type catches everything, including KeyboardInterrupt and SystemExit.",
    recommendation="Catch the specific exceptions you expect (for example `except (OSError, ValueError):`) and log or re-raise unexpected ones.",
    why="A bare except hides real bugs and makes Ctrl+C and sys.exit() fail to stop the program.",
    consequence="Errors disappear silently, failures are hard to debug, and security checks that raise can be skipped.",
    vulnerable_example="try:\n    risky()\nexcept:\n    pass",
    safe_example="try:\n    risky()\nexcept OSError as exc:\n    logger.warning('risky failed: %s', exc)",
    references=("https://docs.python.org/3/tutorial/errors.html#handling-exceptions", "https://peps.python.org/pep-0008/#programming-recommendations"),
    equivalents=("E722", "B001", "B110", "B112"),
    positive=("try:\n    x()\nexcept:\n    y()\n", "try:\n    x()\nexcept:\n    pass\n"),
    negative=("try:\n    x()\nexcept ValueError:\n    y()\n", "try:\n    x()\nexcept Exception as e:\n    log(e)\n"),
)
def check_bare_except(ctx, rule_):
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            if _swallows(node.body):
                yield Hit(line=node.lineno, severity="Medium", confidence="High", status="Confirmed",
                          detail="The handler catches everything and then discards the error.",
                          title="Bare except that swallows all errors")
            else:
                yield Hit(line=node.lineno, status="Confirmed", detail="Everything, including KeyboardInterrupt, is caught.")


@rule(
    id="CG071", name="Broad exception silently ignored", category="Code Quality", severity="Low", confidence="High",
    description="`except Exception: pass` (or continue) hides every error from the surrounding code.",
    recommendation="Handle the specific error you expect, or at least log it so failures are visible.",
    why="Silently ignoring all errors means bugs, failed security checks and corrupted data go unnoticed.",
    consequence="The program continues in an unexpected state, and the root cause is nearly impossible to find later.",
    vulnerable_example="try:\n    check_permission(user)\nexcept Exception:\n    pass",
    safe_example="try:\n    check_permission(user)\nexcept PermissionError:\n    deny()\nexcept Exception:\n    logger.exception('permission check failed')\n    raise",
    references=("https://docs.python.org/3/tutorial/errors.html",),
    equivalents=("B110", "B112", "S110", "S112", "SIM105"),
    positive=("try:\n    x()\nexcept Exception:\n    pass\n", "for i in r:\n    try:\n        x()\n    except Exception:\n        continue\n"),
    negative=("try:\n    x()\nexcept KeyError:\n    pass\n", "try:\n    x()\nexcept Exception:\n    log()\n", "try:\n    x()\nexcept Exception:\n    raise\n"),
)
def check_swallowed_exception(ctx, rule_):
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.ExceptHandler) and node.type is not None:
            names = {ctx.qualname(t) for t in (node.type.elts if isinstance(node.type, ast.Tuple) else [node.type])}
            if names & {"Exception", "BaseException"} and _swallows(node.body):
                yield Hit(line=node.lineno, status="Confirmed", detail="The error is caught and ignored without logging.")


def _always_exits(stmt, ctx) -> bool:
    if isinstance(stmt, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) and ctx.call_name(stmt.value) in NORETURN_CALLS:
        return True
    if isinstance(stmt, ast.If) and stmt.orelse:
        return _block_exits(stmt.body, ctx) and _block_exits(stmt.orelse, ctx)
    if isinstance(stmt, ast.While) and isinstance(stmt.test, ast.Constant) and stmt.test.value is True:
        return not any(isinstance(n, ast.Break) and _owning_loop(n, stmt, ctx) for n in ast.walk(stmt))
    return False


def _owning_loop(brk, loop, ctx) -> bool:
    cur = ctx.parents.get(brk)
    while cur is not None:
        if isinstance(cur, (ast.For, ast.While, ast.AsyncFor)):
            return cur is loop
        cur = ctx.parents.get(cur)
    return False


def _block_exits(block, ctx) -> bool:
    return any(_always_exits(s, ctx) for s in block)


@rule(
    id="CG072", name="Unreachable code", category="Code Quality", severity="Low", confidence="High",
    description="Statements appear after return, raise, break, continue, sys.exit() or an infinite loop and can never run.",
    recommendation="Delete the dead code, or move it before the statement that ends the block. Unreachable code often means a logic error.",
    why="The program always leaves the block before reaching these lines, so they never execute.",
    consequence="Cleanup, validation or logging you expect to happen is silently skipped, and readers are misled.",
    vulnerable_example="def f(x):\n    return x\n    log('done')  # never runs",
    safe_example="def f(x):\n    log('done')\n    return x",
    references=("https://docs.python.org/3/reference/simple_stmts.html#the-return-statement",),
    positive=("def f():\n    return 1\n    print('x')\n", "def f():\n    raise ValueError()\n    x = 1\n", "import sys\nsys.exit(1)\nprint('x')\n",
              "def f():\n    while True:\n        pass\n    return 1\n"),
    negative=("def f(x):\n    if x:\n        return 1\n    return 2\n", "def f():\n    while True:\n        break\n    return 1\n", "def f():\n    try:\n        return 1\n    finally:\n        cleanup()\n"),
)
def check_unreachable(ctx, rule_):
    for node in ast.walk(ctx.tree):
        for field_name in BODY_FIELDS:
            block = getattr(node, field_name, None)
            if not isinstance(block, list):
                continue
            for index, stmt in enumerate(block[:-1]):
                if isinstance(stmt, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)):
                    continue
                if _always_exits(stmt, ctx):
                    nxt = block[index + 1]
                    yield hit_for(nxt, status="Confirmed", detail=f"The statement on line {stmt.lineno} always leaves this block first.")
                    break


def _is_guard_clause(func, assert_node) -> bool:
    """True when only docstrings/other asserts precede the assert, i.e. it guards the arguments."""
    for stmt in func.body:
        if stmt is assert_node:
            return True
        is_doc = isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
        if not (isinstance(stmt, ast.Assert) or is_doc):
            return False
    return False


@rule(
    id="CG073", name="assert used for validation", category="Code Quality", severity="Low", confidence="Medium",
    description="assert is used to check inputs or permissions. Python removes assert statements when run with -O.",
    recommendation="Raise an explicit exception (ValueError, PermissionError) for validation and access checks. Keep assert for tests and internal invariants.",
    why="Assertions are a debugging aid. Running `python -O` (common in production) deletes them, along with the checks.",
    consequence="Validation or authorization silently stops working in optimized mode, which can lead to privilege escalation.",
    vulnerable_example="def delete(user, item):\n    assert user.is_admin\n    item.delete()",
    safe_example="def delete(user, item):\n    if not user.is_admin:\n        raise PermissionError('admin required')\n    item.delete()",
    references=("https://docs.python.org/3/reference/simple_stmts.html#the-assert-statement", "https://cwe.mitre.org/data/definitions/617.html"),
    equivalents=("B101", "S101"),
    positive=("def f(user):\n    assert user.is_admin\n", "def f(x):\n    assert isinstance(x, int)\n", "def f(x):\n    assert x is not None, 'must be valid'\n"),
    negative=("assert 1 + 1 == 2\n", "def test_a():\n    assert f(1) == 2\n", "def f(items):\n    items.sort()\n    assert items == sorted(items)\n"),
    skip_in_tests=True,
)
def check_assert(ctx, rule_):
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Assert):
            continue
        func = ctx.enclosing_function(node)
        if func is None or func.name.startswith("test"):
            continue
        params = {a.arg for a in func.args.args + func.args.kwonlyargs + func.args.posonlyargs} - {"self", "cls"}
        test_src = ast.unparse(node.test)
        msg_src = ast.unparse(node.msg) if node.msg is not None else ""
        names = {n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)}
        checks_input = bool(params & names) and ("isinstance" in test_src or "is not None" in test_src or " in " in test_src or "len(" in test_src or
                                                  re.search(r"[<>]=?|==|!=", test_src) or isinstance(node.test, (ast.Name, ast.Attribute)))
        security = VALIDATION_WORDS.search(test_src + " " + msg_src)
        if security:
            yield hit_for(node, severity="Medium", confidence="Medium", detail="The assertion appears to enforce validation or access control.")
        elif checks_input and _is_guard_clause(func, node):
            yield hit_for(node, detail="The assertion checks a function argument.")
