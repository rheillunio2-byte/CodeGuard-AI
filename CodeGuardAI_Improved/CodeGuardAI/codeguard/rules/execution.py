"""Code execution and command execution rules (CG001-CG004, CG010-CG012)."""
from __future__ import annotations

import ast

from ..context import TAINT_SOURCE
from .base import Hit, graded, hit_for, rule

OWASP_INJ = "https://owasp.org/Top10/A03_2021-Injection/"
CWE_95 = "https://cwe.mitre.org/data/definitions/95.html"
CWE_78 = "https://cwe.mitre.org/data/definitions/78.html"
SUBPROCESS_FUNCS = {
    "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen",
}


def _first_arg(ctx, call, name=""):
    return ctx.arg(call, 0, name)


@rule(
    id="CG001", name="Use of eval()", category="Code Execution", severity="High", confidence="Medium",
    description="eval() runs a string as Python code.",
    recommendation="Parse the data instead of executing it: json.loads() for JSON, ast.literal_eval() for Python literals, int()/float() for numbers.",
    why="eval() does not just read data, it runs it. Whoever controls the string controls your program.",
    consequence="An attacker who reaches the evaluated string can run any Python code: read files, steal secrets, or take over the host.",
    vulnerable_example="def calc(expr):\n    return eval(expr)  # expr = \"__import__('os').system('rm -rf /')\"",
    safe_example="import ast\n\ndef calc(expr):\n    return ast.literal_eval(expr)  # only accepts literals",
    references=(CWE_95, "https://docs.python.org/3/library/ast.html#ast.literal_eval"),
    equivalents=("B307",),
    positive=("def f(x):\n    return eval(x)\n", "eval(input())\n", "import builtins\nbuiltins.eval(s)\n"),
    negative=("# eval(x) in a comment\n", "s = 'eval(x)'\n", "import ast\nast.literal_eval(x)\n", "model.eval()\n"),
)
def check_eval(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) in {"eval", "builtins.eval"}:
            sev, conf, status, detail = graded(ctx, _first_arg(ctx, call, "expression"), call, "High", "evaluated string")
            yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG002", name="Use of exec()", category="Code Execution", severity="High", confidence="Medium",
    description="exec() runs a string as Python statements.",
    recommendation="Replace dynamic execution with explicit functions, a dispatch dictionary, or a purpose-built parser.",
    why="exec() executes arbitrary statements, which is even more powerful than eval().",
    consequence="If any part of the string is attacker-controlled, the attacker gets full code execution in your process.",
    vulnerable_example="def run(snippet):\n    exec(snippet)",
    safe_example="ACTIONS = {\"start\": start, \"stop\": stop}\n\ndef run(name):\n    ACTIONS[name]()  # only known functions can be called",
    references=(CWE_95,),
    equivalents=("B102",),
    positive=("def f(code):\n    exec(code)\n", "exec(input())\n"),
    negative=("# exec(code)\n", "executor.exec_run('ls')\n", "x = 'exec(a)'\n"),
)
def check_exec(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) in {"exec", "builtins.exec", "execfile"}:
            sev, conf, status, detail = graded(ctx, _first_arg(ctx, call, "source"), call, "High", "executed code")
            yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG003", name="compile() on dynamic source", category="Code Execution", severity="Medium", confidence="Low",
    description="compile() turns a non-literal string into executable code.",
    recommendation="Avoid compiling code from strings. If you must, restrict inputs to a validated allow-list.",
    why="compile() on its own does not run code, but its output is almost always passed to exec() or eval().",
    consequence="Together with exec()/eval() it allows arbitrary code execution from attacker-controlled text.",
    vulnerable_example="code = compile(user_source, '<user>', 'exec')\nexec(code)",
    safe_example="# Prefer explicit, reviewed functions over generated code\nresult = handlers[name](arg)",
    references=(CWE_95,),
    positive=("def f(src):\n    return compile(src, 'x', 'exec')\n",),
    negative=("c = compile('1 + 1', 'x', 'eval')\n", "import re\np = re.compile(x)\n"),
)
def check_compile(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) in {"compile", "builtins.compile"}:
            parent = ctx.parents.get(call)
            if isinstance(parent, ast.Call) and ctx.call_name(parent) in {"eval", "exec"}:
                continue  # already reported by CG001/CG002
            arg = _first_arg(ctx, call, "source")
            if arg is not None and not ctx.is_safe_value(arg):
                sev, conf, status, detail = graded(ctx, arg, call, "Medium", "source string")
                yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG004", name="Unsafe dynamic import", category="Code Execution", severity="Medium", confidence="Low",
    description="__import__() or importlib.import_module() is called with a non-literal module name.",
    recommendation="Import from a fixed allow-list of module names instead of passing user-controlled text.",
    why="Importing a module runs its top-level code. If an attacker can choose the module name they can load unexpected code.",
    consequence="Loading attacker-chosen modules can execute code or expose internal functionality.",
    vulnerable_example="def load(name):\n    return importlib.import_module(name)",
    safe_example="PLUGINS = {\"csv\": \"app.plugins.csv\", \"json\": \"app.plugins.json\"}\n\ndef load(name):\n    return importlib.import_module(PLUGINS[name])",
    references=(CWE_95,),
    positive=("import importlib\ndef f(n):\n    return importlib.import_module(n)\n", "def f(n):\n    return __import__(n)\n"),
    negative=("import importlib\nm = importlib.import_module('json')\n", "m = __import__('os')\n"),
)
def check_dynamic_import(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) in {"__import__", "importlib.import_module", "importlib.__import__"}:
            arg = _first_arg(ctx, call, "name")
            if arg is not None and not ctx.is_safe_value(arg):
                sev, conf, status, detail = graded(ctx, arg, call, "Medium", "module name")
                yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


# ------------------------------------------------------------------ commands
@rule(
    id="CG010", name="Shell command via os.system()/os.popen()", category="Command Execution", severity="High", confidence="Medium",
    description="The command string is interpreted by the system shell.",
    recommendation="Use subprocess.run([...], shell=False) with a list of arguments, and validate or allow-list user input.",
    why="Shells interpret characters such as ; | & $( ). Splicing user text into a shell command lets it add extra commands.",
    consequence="Command injection: an attacker can run arbitrary commands with your program's privileges.",
    vulnerable_example="import os\n\ndef ping(host):\n    os.system(\"ping -c 1 \" + host)  # host = \"x; rm -rf ~\"",
    safe_example="import subprocess\n\ndef ping(host):\n    subprocess.run([\"ping\", \"-c\", \"1\", host], check=True)",
    references=(CWE_78, OWASP_INJ),
    equivalents=("B605", "B602", "B604"),
    positive=("import os\ndef f(h):\n    os.system('ping ' + h)\n", "from os import system as s\ns(input())\n", "import os\nos.popen(cmd)\n"),
    negative=("# os.system(x)\n", "system('ls')\n", "import os\nos.getcwd()\n", "import shlex\nclass A:\n    def system(self, c):\n        pass\n"),
)
def check_os_system(ctx, rule_):
    names = {"os.system", "os.popen", "commands.getoutput", "commands.getstatusoutput",
             "subprocess.getoutput", "subprocess.getstatusoutput"}
    for call in ctx.calls():
        if ctx.call_name(call) in names:
            sev, conf, status, detail = graded(ctx, _first_arg(ctx, call, "command"), call, "High", "command")
            yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG011", name="subprocess call with shell=True", category="Command Execution", severity="High", confidence="Medium",
    description="subprocess is told to run the command through a shell.",
    recommendation="Pass the command as a list and leave shell=False (the default). Only use shell=True for trusted, constant commands.",
    why="With shell=True the command string is parsed by the shell, so special characters in any variable become shell syntax.",
    consequence="Command injection when any part of the command is influenced by users, files, or network data.",
    vulnerable_example="import subprocess\n\nsubprocess.run(f\"tar xf {archive}\", shell=True)",
    safe_example="import subprocess\n\nsubprocess.run([\"tar\", \"xf\", archive], check=True)",
    references=(CWE_78, "https://docs.python.org/3/library/subprocess.html#security-considerations"),
    equivalents=("B602", "B604"),
    positive=("import subprocess\ndef f(a):\n    subprocess.run('tar ' + a, shell=True)\n", "import subprocess as sp\nsp.Popen(input(), shell=True)\n"),
    negative=("import subprocess\nsubprocess.run(['ls', '-l'])\n", "import subprocess\nsubprocess.run(['ls'], shell=False)\n", "def run(x, shell=True):\n    pass\n"),
)
def check_shell_true(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) in SUBPROCESS_FUNCS:
            flag = ctx.kwarg(call, "shell")
            if isinstance(flag, ast.Constant) and flag.value is True:
                sev, conf, status, detail = graded(ctx, _first_arg(ctx, call, "args"), call, "High", "command")
                yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG012", name="Command string built from variables", category="Command Execution", severity="Medium", confidence="Medium",
    description="A subprocess command is assembled by string concatenation/formatting, or untrusted data is placed in an argument list.",
    recommendation="Build the command as a list of separate arguments, validate user values against an allow-list, and use '--' to end option parsing when needed.",
    why="Building commands from strings is fragile and invites injection. Even without a shell, an untrusted value that starts with '-' can be read as an option (argument injection).",
    consequence="Unexpected commands or options may run, changing what the program does.",
    vulnerable_example="subprocess.run(\"git clone \" + url)\nsubprocess.run([\"git\", \"clone\", url])  # url = \"--upload-pack=...\"",
    safe_example="if not url.startswith(\"https://\"):\n    raise ValueError(\"bad url\")\nsubprocess.run([\"git\", \"clone\", \"--\", url], check=True)",
    references=(CWE_78,),
    equivalents=("B603", "B607"),
    positive=("import subprocess\ndef f(a):\n    subprocess.run('ls ' + a)\n", "import subprocess\nsubprocess.run(['git', 'clone', input()])\n"),
    negative=("import subprocess\nsubprocess.run(['ls', '-l'])\n", "import subprocess\nsubprocess.run('ls -l', shell=False)\n", "import subprocess\nsubprocess.run(['ls', str(int(n))])\n"),
)
def check_command_construction(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) not in SUBPROCESS_FUNCS:
            continue
        flag = ctx.kwarg(call, "shell")
        if isinstance(flag, ast.Constant) and flag.value is True:
            continue  # CG011 owns this case
        arg = _first_arg(ctx, call, "args")
        if arg is None:
            continue
        if ctx.unsafe_parts(arg):
            sev, conf, status, detail = graded(ctx, arg, call, "Medium", "command string")
            if sev == "Critical":
                sev = "High"
            yield hit_for(call, severity=sev, confidence=conf, status=status,
                          detail="The command is built by string formatting. " + detail)
        elif isinstance(arg, (ast.List, ast.Tuple)) and any(
            ctx.taint_of(e, call) == TAINT_SOURCE and not ctx.is_safe_value(e) for e in arg.elts[1:]
        ):
            yield hit_for(call, severity="Low", confidence="Medium", status="Possible",
                          detail="Untrusted input is passed as a command argument; it could be interpreted as an option.")
