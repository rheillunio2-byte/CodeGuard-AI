"""Injection rules: SQL (CG020), templates (CG021) and output escaping (CG022)."""
from __future__ import annotations

import ast
import re

from ..context import TAINT_NONE, TAINT_PARAM, TAINT_SOURCE
from .base import Hit, graded, hit_for, rule

SQL_METHODS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "text", "extra"}
SQL_KEYWORDS = re.compile(r"\b(select|insert|update|delete|drop|create|alter|where|from|union|values|join)\b", re.I)
CWE_89 = "https://cwe.mitre.org/data/definitions/89.html"
CWE_1336 = "https://cwe.mitre.org/data/definitions/1336.html"
CWE_79 = "https://cwe.mitre.org/data/definitions/79.html"


@rule(
    id="CG020", name="SQL query built with string formatting", category="Injection", severity="High", confidence="Medium",
    description="A SQL statement is assembled with f-strings, %, + or .format() and passed to a database call.",
    recommendation="Use parameterized queries: put placeholders (? or %s) in the SQL and pass values as a separate argument.",
    why="When values are pasted into SQL text, the database cannot tell your SQL from the user's input. Quotes in the input change the query's meaning.",
    consequence="SQL injection: attackers can read or modify other users' data, bypass logins, or delete tables.",
    vulnerable_example="cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")  # name = \"x' OR '1'='1\"",
    safe_example="cur.execute(\"SELECT * FROM users WHERE name = ?\", (name,))",
    references=(CWE_89, "https://owasp.org/Top10/A03_2021-Injection/", "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html"),
    equivalents=("B608",),
    positive=(
        "def f(c, name):\n    c.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n",
        "def f(c, n):\n    c.execute(\"SELECT * FROM u WHERE n = '%s'\" % n)\n",
        "def f(c, n):\n    q = \"SELECT * FROM u WHERE n = \" + n\n    c.execute(q)\n",
        "def f(c, n):\n    c.execute(\"DELETE FROM u WHERE n = {}\".format(n))\n",
    ),
    negative=(
        "def f(c, n):\n    c.execute(\"SELECT * FROM u WHERE n = ?\", (n,))\n",
        "c.execute('SELECT 1')\n",
        "def f(c, n):\n    c.execute(f\"SELECT * FROM u LIMIT {int(n)}\")\n",
        "Q = 'SELECT * FROM u'\ndef f(c):\n    c.execute(Q)\n",
        "c.execute('SELECT ' + 'a, b' + ' FROM t')\n",
    ),
)
def check_sql_injection(ctx, rule_):
    for call in ctx.calls():
        method = ctx.method_name(call)
        qual = ctx.call_name(call) or ""
        if method not in SQL_METHODS and qual not in {"sqlalchemy.text", "text", "pandas.read_sql", "pandas.read_sql_query"}:
            continue
        arg = ctx.arg(call, 0, "sql") or ctx.kwarg(call, "query") or ctx.kwarg(call, "statement")
        if arg is None:
            continue
        parts = ctx.unsafe_parts(arg)
        if not parts:
            continue
        level = max((ctx.taint_of(p, call) for p in parts), default=TAINT_NONE)
        text = ctx.static_text(arg)
        has_sql = bool(SQL_KEYWORDS.search(text))
        related = ()
        if isinstance(arg, ast.Name):
            built = ctx.resolve_name(arg)
            if built is not arg and hasattr(built, "lineno"):
                related = (built.lineno,)
        if level == TAINT_SOURCE:
            sev, conf, status, why = "Critical", "High", "Confirmed", "The query includes untrusted input (input(), request data or sys.argv)."
        elif level == TAINT_PARAM:
            sev, conf, status, why = "High", "Medium", "Possible", "The query includes a function parameter, which callers may fill with untrusted data."
        else:
            sev, conf, status, why = "Medium", "Medium", "Possible", "The query is built dynamically; CodeGuard could not trace the interpolated values to untrusted input."
        if not has_sql:
            sev = "Medium" if sev in ("Critical", "High") else sev
            conf = "Low"
            why += " No SQL keywords were visible in the literal text, so this may not be a SQL statement."
        yield hit_for(call, severity=sev, confidence=conf, status=status, detail=why, related_lines=related)


@rule(
    id="CG021", name="Template built from dynamic text", category="Injection", severity="High", confidence="Medium",
    description="A template engine compiles a template string that is not a literal.",
    recommendation="Keep template text in fixed files or literals and pass user data only as render() variables.",
    why="Template engines can run expressions. If the template itself includes user text, the user can write expressions (server-side template injection).",
    consequence="In Jinja2/Mako, template injection frequently leads to remote code execution.",
    vulnerable_example="from flask import render_template_string\n\nreturn render_template_string(\"Hello \" + name)  # name = \"{{ ... }}\"",
    safe_example="return render_template_string(\"Hello {{ name }}\", name=name)",
    references=(CWE_1336, "https://portswigger.net/web-security/server-side-template-injection"),
    positive=(
        "from flask import render_template_string\ndef f(n):\n    return render_template_string('Hi ' + n)\n",
        "import jinja2\ndef f(t):\n    return jinja2.Template(t).render()\n",
    ),
    negative=(
        "from flask import render_template_string\ndef f(n):\n    return render_template_string('Hi {{ n }}', n=n)\n",
        "import jinja2\nt = jinja2.Template('Hello {{ x }}')\n",
    ),
)
def check_template_injection(ctx, rule_):
    names = {"flask.render_template_string", "jinja2.Template", "mako.template.Template", "jinja2.Environment.from_string"}
    for call in ctx.calls():
        qual = ctx.call_name(call)
        method = ctx.method_name(call)
        if qual in names or method == "from_string":
            arg = ctx.arg(call, 0, "source") or ctx.kwarg(call, "text") or ctx.kwarg(call, "template")
            if arg is None or ctx.is_safe_value(arg):
                continue
            sev, conf, status, detail = graded(ctx, arg, call, "High", "template")
            yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG022", name="HTML escaping disabled or bypassed", category="Injection", severity="Medium", confidence="Medium",
    description="Jinja2 autoescape is off, or a dynamic value is marked as safe HTML.",
    recommendation="Enable autoescape (select_autoescape()) and only mark HTML as safe after sanitizing it, or avoid Markup()/mark_safe() on dynamic data.",
    why="Autoescaping turns characters like < and > into harmless text. Without it, user text can include <script> tags.",
    consequence="Cross-site scripting (XSS): attackers run JavaScript in other users' browsers.",
    vulnerable_example="env = jinja2.Environment(autoescape=False)\nhtml = mark_safe(user_comment)",
    safe_example="env = jinja2.Environment(autoescape=jinja2.select_autoescape())\nhtml = escape(user_comment)",
    references=(CWE_79, "https://jinja.palletsprojects.com/en/latest/api/#autoescaping"),
    equivalents=("B701", "B703", "B308"),
    positive=(
        "import jinja2\nenv = jinja2.Environment(autoescape=False)\n",
        "import jinja2\nenv = jinja2.Environment(loader=x)\n",
        "from django.utils.safestring import mark_safe\ndef f(c):\n    return mark_safe(c)\n",
    ),
    negative=(
        "import jinja2\nenv = jinja2.Environment(autoescape=True)\n",
        "import jinja2\nenv = jinja2.Environment(autoescape=jinja2.select_autoescape())\n",
        "from django.utils.safestring import mark_safe\nx = mark_safe('<b>hi</b>')\n",
    ),
)
def check_autoescape(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        if qual == "jinja2.Environment":
            flag = ctx.kwarg(call, "autoescape")
            if flag is None:
                yield hit_for(call, severity="Medium", confidence="Low",
                              detail="jinja2.Environment() has autoescape off by default.", title="Jinja2 autoescape not enabled")
            elif isinstance(flag, ast.Constant) and flag.value is False:
                yield hit_for(call, severity="Medium", confidence="High", status="Confirmed",
                              detail="autoescape=False is set explicitly.", title="Jinja2 autoescape disabled")
        elif qual in {"django.utils.safestring.mark_safe", "markupsafe.Markup", "flask.Markup", "jinja2.Markup"}:
            arg = ctx.arg(call, 0, "s")
            if arg is not None and not ctx.is_safe_value(arg):
                sev, conf, status, detail = graded(ctx, arg, call, "Medium", "HTML string")
                yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail,
                              title="Dynamic value marked as safe HTML")
