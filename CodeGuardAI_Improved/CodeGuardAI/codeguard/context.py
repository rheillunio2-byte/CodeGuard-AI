"""Shared AST helpers: import-alias resolution and lightweight taint tracking.

The submitted code is only *parsed* (``ast.parse``); it is never imported,
compiled or executed.

Taint levels
------------
0  no evidence of untrusted data
1  a function parameter or environment value (may be attacker controlled)
2  a direct untrusted source: input(), sys.argv, request.*, stdin
"""
from __future__ import annotations

import ast
import re
from collections import defaultdict
from typing import Dict, Iterator, List, Optional, Tuple

from .redact import redact_text

TAINT_NONE, TAINT_PARAM, TAINT_SOURCE = 0, 1, 2

SOURCE_CALLS = {"input", "raw_input", "sys.stdin.read", "sys.stdin.readline", "sys.stdin.readlines"}
SOURCE_ROOTS = {"request", "flask.request", "sys.argv", "self.request", "cherrypy.request"}
PARAM_ROOTS = {"os.environ"}
PARAM_CALLS = {"os.getenv", "os.environ.get"}
# Calls whose result is safe to interpolate for injection purposes.
SANITIZERS = {
    "int", "float", "bool", "len", "abs", "round", "hash", "id", "ord",
    "shlex.quote", "pipes.quote", "os.path.basename", "werkzeug.utils.secure_filename",
    "secure_filename", "html.escape", "markupsafe.escape", "escape", "re.escape",
    "urllib.parse.quote", "uuid.uuid4", "uuid.uuid1", "ast.literal_eval", "json.dumps",
}
SKIP_SELF = {"self", "cls"}

_TEST_FILE = re.compile(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$")


class ScopeInfo:
    def __init__(self) -> None:
        self.taint: Dict[str, int] = {}
        self.assigns: Dict[str, List[Tuple[int, ast.expr]]] = defaultdict(list)
        self.params: set = set()


def _target_names(target: ast.AST) -> List[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in target.elts:
            out.extend(_target_names(elt))
        return out
    if isinstance(target, ast.Starred):
        return _target_names(target.value)
    return []


def _scope_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """Walk a scope without descending into nested function/class bodies."""
    stack = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))


class Context:
    def __init__(self, source: str, filename: str, tree: Optional[ast.AST] = None) -> None:
        self.source = source
        self.filename = filename
        self.lines = source.splitlines()
        self.tree: ast.Module = tree or ast.parse(source)  # may raise SyntaxError
        self.is_test_file = bool(_TEST_FILE.search(filename.replace("\\", "/")))
        self.flagged: Dict[int, set] = defaultdict(set)  # line -> rule ids already reported
        self.parents: Dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(self.tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        self.aliases: Dict[str, str] = {}
        self._collect_imports()
        self._scopes: Dict[ast.AST, ScopeInfo] = {}
        self._build_scope(self.tree)

    # ------------------------------------------------------------------ imports
    def _collect_imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        self.aliases[alias.asname] = alias.name
                    else:
                        root = alias.name.split(".")[0]
                        self.aliases.setdefault(root, root)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    if alias.name != "*":
                        self.aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"

    def qualname(self, node: ast.AST) -> Optional[str]:
        """Dotted name of a Name/Attribute chain with imports resolved."""
        parts: List[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        root = self.aliases.get(node.id, node.id)
        return ".".join([root] + list(reversed(parts)))

    def call_name(self, call: ast.Call) -> Optional[str]:
        return self.qualname(call.func)

    @staticmethod
    def method_name(call: ast.Call) -> Optional[str]:
        return call.func.attr if isinstance(call.func, ast.Attribute) else None

    def calls(self) -> Iterator[ast.Call]:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                yield node

    @staticmethod
    def kwarg(call: ast.Call, name: str) -> Optional[ast.expr]:
        for kw in call.keywords:
            if kw.arg == name:
                return kw.value
        return None

    @staticmethod
    def arg(call: ast.Call, index: int, name: str = "") -> Optional[ast.expr]:
        if index < len(call.args) and not isinstance(call.args[index], ast.Starred):
            return call.args[index]
        if name:
            return Context.kwarg(call, name)
        return None

    # ------------------------------------------------------------------ scopes
    def scope_of(self, node: ast.AST) -> ast.AST:
        cur = self.parents.get(node)
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                return cur
            cur = self.parents.get(cur)
        return self.tree

    def enclosing_function(self, node: ast.AST) -> Optional[ast.AST]:
        scope = self.scope_of(node)
        return scope if scope is not self.tree else None

    def _build_scope(self, scope: ast.AST) -> None:
        info = ScopeInfo()
        self._scopes[scope] = info
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            a = scope.args
            for arg in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs) + [x for x in (a.vararg, a.kwarg) if x]:
                if arg.arg not in SKIP_SELF:
                    info.taint[arg.arg] = TAINT_PARAM
                    info.params.add(arg.arg)
        nodes = sorted(
            (n for n in _scope_nodes(scope) if hasattr(n, "lineno")),
            key=lambda n: (n.lineno, getattr(n, "col_offset", 0)),
        )
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._record(info, _target_names(target), node.value, node.lineno)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self._record(info, _target_names(node.target), node.value, node.lineno)
            elif isinstance(node, ast.AugAssign):
                names = _target_names(node.target)
                if names:
                    merged = ast.BinOp(left=ast.Name(id=names[0], ctx=ast.Load()), op=node.op, right=node.value)
                    ast.copy_location(merged, node)
                    self._record(info, names, merged, node.lineno, keep_old_taint=True)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                level = self._taint(node.iter, info)
                for name in _target_names(node.target):
                    info.taint[name] = level
                    info.assigns[name].append((node.lineno, node.iter))
            elif isinstance(node, ast.NamedExpr):
                self._record(info, _target_names(node.target), node.value, node.lineno)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    if item.optional_vars is not None:
                        level = self._taint(item.context_expr, info)
                        for name in _target_names(item.optional_vars):
                            info.taint[name] = level
                            info.assigns[name].append((node.lineno, item.context_expr))
        for node in nodes:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and node not in self._scopes:
                self._build_scope(node)
        # Nested functions are reached through ast.walk as well (methods in classes).
        for node in ast.walk(scope):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and node not in self._scopes:
                self._build_scope(node)

    def _record(self, info: ScopeInfo, names: List[str], value: ast.expr, lineno: int, keep_old_taint: bool = False) -> None:
        level = self._taint(value, info)
        for name in names:
            old = info.taint.get(name, 0)
            info.taint[name] = max(old, level) if keep_old_taint else level
            info.assigns[name].append((lineno, value))

    def _lookup(self, name: str, node: ast.AST) -> Optional[ScopeInfo]:
        scope = self.scope_of(node)
        info = self._scopes.get(scope)
        if info is not None and (name in info.taint or name in info.assigns):
            return info
        module = self._scopes.get(self.tree)
        if module is not None and (name in module.taint or name in module.assigns):
            return module
        return None

    # ------------------------------------------------------------------ taint
    def taint_of(self, expr: Optional[ast.AST], at: Optional[ast.AST] = None) -> int:
        if expr is None:
            return TAINT_NONE
        info = self._scopes.get(self.scope_of(at or expr)) or self._scopes[self.tree]
        return self._taint(expr, info, at or expr)

    def _taint(self, expr: Optional[ast.AST], info: ScopeInfo, at: Optional[ast.AST] = None) -> int:
        if expr is None or isinstance(expr, ast.Constant):
            return TAINT_NONE
        if isinstance(expr, ast.Name):
            if expr.id in info.taint:
                return info.taint[expr.id]
            module = self._scopes.get(self.tree)
            return module.taint.get(expr.id, TAINT_NONE) if module else TAINT_NONE
        if isinstance(expr, ast.JoinedStr):
            return max([self._taint(v, info) for v in expr.values] or [0])
        if isinstance(expr, ast.FormattedValue):
            return self._taint(expr.value, info)
        if isinstance(expr, ast.BinOp):
            return max(self._taint(expr.left, info), self._taint(expr.right, info))
        if isinstance(expr, ast.BoolOp):
            return max([self._taint(v, info) for v in expr.values] or [0])
        if isinstance(expr, ast.IfExp):
            return max(self._taint(expr.body, info), self._taint(expr.orelse, info))
        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            return max([self._taint(e, info) for e in expr.elts] or [0])
        if isinstance(expr, ast.Dict):
            return max([self._taint(v, info) for v in expr.values if v is not None] or [0])
        if isinstance(expr, (ast.Starred, ast.Await)):
            return self._taint(expr.value, info)
        if isinstance(expr, ast.Subscript):
            qual = self.qualname(expr.value)
            if qual and (qual in SOURCE_ROOTS or any(qual.startswith(r + ".") for r in SOURCE_ROOTS)):
                return TAINT_SOURCE
            if qual and qual in PARAM_ROOTS:
                return TAINT_PARAM
            return self._taint(expr.value, info)
        if isinstance(expr, ast.Attribute):
            qual = self.qualname(expr)
            if qual:
                if qual in SOURCE_ROOTS or any(qual.startswith(r + ".") for r in SOURCE_ROOTS):
                    return TAINT_SOURCE
                if qual in PARAM_ROOTS:
                    return TAINT_PARAM
            if isinstance(expr.value, ast.Name) and expr.value.id in SKIP_SELF:
                return TAINT_NONE
            return self._taint(expr.value, info)
        if isinstance(expr, ast.Call):
            qual = self.call_name(expr)
            if qual in SANITIZERS:
                return TAINT_NONE
            if qual in SOURCE_CALLS:
                return TAINT_SOURCE
            if qual in PARAM_CALLS:
                return TAINT_PARAM
            level = TAINT_NONE
            if isinstance(expr.func, ast.Attribute):
                level = self._taint(expr.func.value, info)
            for arg in expr.args:
                level = max(level, self._taint(arg, info))
            for kw in expr.keywords:
                level = max(level, self._taint(kw.value, info))
            return level
        return TAINT_NONE

    # ------------------------------------------------------- string construction
    def is_safe_value(self, expr: ast.AST, depth: int = 0) -> bool:
        """True for literals, numeric casts and names that only hold literals."""
        if isinstance(expr, ast.Constant):
            return True
        if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
            return all(self.is_safe_value(e, depth) for e in expr.elts)
        if isinstance(expr, ast.Call) and self.call_name(expr) in SANITIZERS:
            return True
        if isinstance(expr, ast.Name) and depth < 3:
            info = self._lookup(expr.id, expr)
            if info is None or expr.id in info.params:
                return False
            values = [v for ln, v in info.assigns.get(expr.id, []) if ln <= getattr(expr, "lineno", 10**9)]
            return bool(values) and self.is_safe_value(values[-1], depth + 1)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
            return self.is_safe_value(expr.left, depth) and self.is_safe_value(expr.right, depth)
        return False

    def unsafe_parts(self, expr: ast.AST, depth: int = 0) -> List[ast.AST]:
        """Non-literal pieces that are spliced into a string being built."""
        if isinstance(expr, ast.JoinedStr):
            out: List[ast.AST] = []
            for value in expr.values:
                if isinstance(value, ast.FormattedValue) and not self.is_safe_value(value.value, depth):
                    out.append(value.value)
            return out
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
            is_str_side = self._looks_like_string(expr.left) or self._looks_like_string(expr.right)
            if not is_str_side and isinstance(expr.op, ast.Add):
                return []
            out = []
            for side in (expr.left, expr.right):
                if isinstance(side, (ast.BinOp, ast.JoinedStr)):
                    out.extend(self.unsafe_parts(side, depth))
                elif isinstance(side, (ast.Tuple, ast.List, ast.Dict)) and isinstance(expr.op, ast.Mod):
                    elts = side.values if isinstance(side, ast.Dict) else side.elts
                    out.extend(e for e in elts if e is not None and not self.is_safe_value(e, depth))
                elif not self.is_safe_value(side, depth) and not self._looks_like_string(side):
                    out.append(side)
            return out
        if isinstance(expr, ast.Call) and self.method_name(expr) == "format":
            out = []
            for arg in list(expr.args) + [kw.value for kw in expr.keywords]:
                if not self.is_safe_value(arg, depth):
                    out.append(arg)
            return out
        if isinstance(expr, ast.Name) and depth < 3:
            info = self._lookup(expr.id, expr)
            if info and expr.id not in info.params:
                values = [v for ln, v in info.assigns.get(expr.id, []) if ln <= getattr(expr, "lineno", 10**9)]
                if values:
                    return self.unsafe_parts(values[-1], depth + 1)
        return []

    def _looks_like_string(self, expr: ast.AST, depth: int = 0) -> bool:
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, (str, bytes))
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp):
            return self._looks_like_string(expr.left, depth) or self._looks_like_string(expr.right, depth)
        if isinstance(expr, ast.Name) and depth < 3:
            resolved = self.resolve_name(expr)
            return resolved is not expr and self._looks_like_string(resolved, depth + 1)
        return False

    def static_text(self, expr: ast.AST) -> str:
        """Concatenated literal fragments of a (possibly interpolated) string."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.JoinedStr):
            return "".join(v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
        if isinstance(expr, ast.BinOp):
            return self.static_text(expr.left) + " " + self.static_text(expr.right)
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            return self.static_text(expr.func.value)
        if isinstance(expr, ast.Name):
            info = self._lookup(expr.id, expr)
            if info:
                values = [v for ln, v in info.assigns.get(expr.id, []) if ln <= getattr(expr, "lineno", 10**9)]
                if values and not isinstance(values[-1], ast.Name):
                    return self.static_text(values[-1])
        return ""

    def resolve_name(self, expr: ast.AST) -> ast.AST:
        """Follow a plain Name to its latest assigned expression (one hop)."""
        if isinstance(expr, ast.Name):
            info = self._lookup(expr.id, expr)
            if info and expr.id not in info.params:
                values = [v for ln, v in info.assigns.get(expr.id, []) if ln <= getattr(expr, "lineno", 10**9)]
                if values:
                    return values[-1]
        return expr

    # ------------------------------------------------------------------ evidence
    def snippet(self, line: int, end_line: Optional[int] = None, max_lines: int = 3) -> str:
        end_line = end_line or line
        end_line = min(end_line, line + max_lines - 1)
        chunk = self.lines[line - 1 : end_line]
        text = "\n".join(l.rstrip() for l in chunk)
        # trim common indent
        indent = min((len(l) - len(l.lstrip()) for l in chunk if l.strip()), default=0)
        if indent:
            text = "\n".join(l[indent:] if l.strip() else l for l in text.split("\n"))
        return redact_text(text.strip("\n"))

    def context_names(self, node: ast.AST) -> List[str]:
        """Names around a node: assignment target, enclosing function, kwarg."""
        names: List[str] = []
        cur: Optional[ast.AST] = node
        while cur is not None:
            parent = self.parents.get(cur)
            if isinstance(parent, ast.Assign):
                for target in parent.targets:
                    names.extend(_target_names(target))
                    if isinstance(target, ast.Attribute):
                        names.append(target.attr)
            elif isinstance(parent, (ast.AnnAssign, ast.AugAssign)):
                names.extend(_target_names(parent.target))
            elif isinstance(parent, ast.keyword) and parent.arg:
                names.append(parent.arg)
            elif isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(parent.name)
                break
            elif isinstance(parent, ast.Return):
                pass
            cur = parent
        return names
