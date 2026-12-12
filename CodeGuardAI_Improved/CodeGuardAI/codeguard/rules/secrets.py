"""Sensitive information rules: hardcoded credentials (CG030, CG031) and exposed config (CG032, CG033)."""
from __future__ import annotations

import ast
import math
import re
from collections import Counter

from ..redact import TOKEN_PATTERNS
from .base import Hit, hit_for, rule

CWE_798 = "https://cwe.mitre.org/data/definitions/798.html"
OWASP_SECRETS = "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"

SECRET_WORDS = {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential", "credentials", "pass"}
SECRET_PAIRS = {("api", "key"), ("access", "key"), ("private", "key"), ("secret", "key"), ("auth", "key"), ("client", "secret"), ("signing", "key"), ("encryption", "key")}
NOT_A_SECRET_LAST = {
    "url", "uri", "path", "file", "filename", "name", "type", "field", "header", "env", "prefix", "suffix",
    "label", "format", "length", "len", "count", "id", "ids", "expiry", "expires", "ttl", "timeout", "help",
    "prompt", "placeholder", "text", "msg", "message", "error", "regex", "pattern", "param", "params",
    "variable", "var", "key_name", "attr", "attribute", "cookie", "endpoint", "dir", "location", "size", "limit",
    "required", "enabled", "mask", "hint", "title", "description", "class", "style",
}
NOT_A_SECRET_ANY = {"max", "min", "num", "total", "n", "mock", "fake", "dummy", "example", "sample", "test"}
PLACEHOLDERS = {
    "", "changeme", "change-me", "change_me", "password", "secret", "token", "xxx", "xxxx", "xxxxx", "todo", "none", "null",
    "example", "test", "dummy", "placeholder", "...", "your_password", "your-password", "your_api_key", "your-api-key",
    "your_token", "insert_key_here", "replace_me", "enter_password", "<password>", "none", "n/a", "na",
}
_PLACEHOLDER_RE = re.compile(r"^(<.*>|\$\{.*\}|\{\{.*\}\}|%\(.*\)s|\*+|x+|\.+|-+|your[-_ ].*|<?your.*here>?)$", re.I)
_ENVNAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def _words(identifier: str):
    parts = re.split(r"[^A-Za-z0-9]+", identifier)
    words = []
    for part in parts:
        words.extend(w.lower() for w in _CAMEL.findall(part) if w)
    return words


def secret_like_name(identifier: str) -> bool:
    words = _words(identifier)
    if not words or words[-1] in NOT_A_SECRET_LAST or any(w in NOT_A_SECRET_ANY for w in words):
        return False
    singular = [w[:-1] if w.endswith("s") and len(w) > 3 else w for w in words]
    if any(w in SECRET_WORDS for w in words + singular):
        return True
    return any((a, b) in SECRET_PAIRS for a, b in zip(words, words[1:])) or "".join(words[-2:]) in {"apikey", "accesskey", "secretkey", "privatekey"}


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if low in PLACEHOLDERS or _PLACEHOLDER_RE.match(value.strip()):
        return True
    if _ENVNAME_RE.match(value.strip()):  # API_KEY = "OPENAI_API_KEY" names an env var
        return True
    return False


def known_token(value: str):
    for label, pattern in TOKEN_PATTERNS:
        if pattern.search(value) and "EXAMPLE" not in value:
            return label
    return None


def _candidates(ctx):
    """Yield (name, value_node, string_value) for credential-like assignments."""
    for node in ast.walk(ctx.tree):
        pairs = []
        if isinstance(node, ast.Assign):
            for target in node.targets:
                pairs.append((target, node.value))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            pairs.append((node.target, node.value))
        elif isinstance(node, ast.keyword) and node.arg:
            pairs.append((ast.Name(id=node.arg), node.value))
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    pairs.append((ast.Name(id=k.value), v))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            positional = list(a.posonlyargs) + list(a.args)
            for arg, default in zip(positional[len(positional) - len(a.defaults):], a.defaults):
                pairs.append((ast.Name(id=arg.arg), default))
            for arg, default in zip(a.kwonlyargs, a.kw_defaults):
                if default is not None:
                    pairs.append((ast.Name(id=arg.arg), default))
        for target, value in pairs:
            if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                continue
            if isinstance(target, ast.Name):
                name = target.id
            elif isinstance(target, ast.Attribute):
                name = target.attr
            elif isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                name = target.slice.value
            else:
                continue
            yield name, node, value, value.value


@rule(
    id="CG030", name="Hardcoded credential", category="Sensitive Data", severity="High", confidence="Medium",
    description="A variable, argument or dictionary key that is named like a secret is assigned a literal string.",
    recommendation="Remove the value from source control, load it from an environment variable or secret manager, and rotate it if it was ever real.",
    why="Anything written in source code is copied to every clone, backup, CI log and sometimes to public repositories.",
    consequence="Anyone who can read the code can use the credential to access the service or database it protects.",
    vulnerable_example="API_KEY = \"example-not-a-real-key\"\nconn = connect(password=\"example-not-real\")",
    safe_example="import os\n\nAPI_KEY = os.environ[\"API_KEY\"]\nconn = connect(password=os.environ[\"DB_PASSWORD\"])",
    references=(CWE_798, OWASP_SECRETS),
    equivalents=("B105", "B106", "B107"),
    positive=(
        "api_key = 'abcde123456XYZ'\n",
        "def f():\n    connect(password='S3cr3t-Pa55')\n",
        "cfg = {'password': 'example-not-real'}\n",
        "class C:\n    secret_key = 'k3y-9f8a7b6c5d'\n",
        "password: str = 'Sup3rS3cret!'\n",
    ),
    negative=(
        "api_key = os.environ['API_KEY']\n",
        "password = ''\n",
        "password = 'changeme'\n",
        "API_KEY = 'OPENAI_API_KEY'\n",
        "max_tokens = 'abcdefgh'\n",
        "token_type = 'Bearer-Token'\n",
        "password_field = 'password-input-1'\n",
        "password = '<your password here>'\n",
        "api_key = None\n",
    ),
)
def check_hardcoded_credentials(ctx, rule_):
    for name, node, value_node, value in _candidates(ctx):
        if not secret_like_name(name):
            continue
        stripped = value.strip()
        if len(stripped) < 4 or looks_like_placeholder(stripped):
            continue
        if " " in stripped and len(stripped.split()) > 3:
            continue  # prose / UI message rather than a credential
        label = known_token(stripped)
        strong_name = bool(set(_words(name)) & {"password", "passwd", "pwd", "secret", "apikey"}) or "api" in _words(name)
        if label:
            sev, conf, detail = "Critical", "High", f"The value matches the format of a {label}."
        elif len(stripped) >= 8 and entropy(stripped) >= 3.0 and strong_name:
            sev, conf, detail = "High", "High", f"'{name}' is assigned a {len(stripped)}-character literal with high randomness."
        else:
            sev, conf, detail = "High", "Medium", f"'{name}' is assigned a {len(stripped)}-character literal."
        if ctx.is_test_file:
            sev, conf, detail = "Low", "Low", detail + " The file looks like a test, so this may be fake data."
        ctx.flagged[value_node.lineno].add("CG030")
        yield hit_for(value_node, severity=sev, confidence=conf, status="Confirmed" if conf == "High" else "Possible",
                      detail=detail, redact=(value,))


@rule(
    id="CG031", name="Known API key or token format", category="Sensitive Data", severity="Critical", confidence="High",
    description="Text matches the format of a provider access key, private key or token.",
    recommendation="Revoke and rotate the credential immediately, then load its replacement from the environment or a secret manager.",
    why="Provider keys have distinctive formats. Finding one in code almost always means a live credential was committed.",
    consequence="Attackers continuously scan public repositories for these formats and abuse leaked keys within minutes.",
    vulnerable_example="aws_key = \"AKIA...................\"",
    safe_example="aws_key = os.environ[\"AWS_ACCESS_KEY_ID\"]",
    references=(CWE_798, OWASP_SECRETS),
    positive=("x = 'AKIAQWERTYUIOPASDFGH'\n", "# token ghp_abcdefghijklmnopqrstuvwxyz0123456789\n", "k = 'sk-abcdefghijklmnopqrstuvwxyz123456'\n"),
    negative=("x = 'AKIAIOSFODNN7EXAMPLE'\n", "x = 'hello world'\n"),
)
def check_token_formats(ctx, rule_):
    for number, line in enumerate(ctx.lines, 1):
        if "CG030" in ctx.flagged.get(number, ()):
            continue
        for label, pattern in TOKEN_PATTERNS:
            match = pattern.search(line)
            if match and "EXAMPLE" not in match.group(0):
                sev, conf = ("Low", "Low") if ctx.is_test_file else ("Critical", "High")
                yield Hit(line=number, severity=sev, confidence=conf, status="Confirmed",
                          detail=f"The text matches the format of a {label}.", redact=(match.group(0),),
                          title=f"{label} found in source")
                break


@rule(
    id="CG032", name="Debug mode or permissive host configuration", category="Sensitive Data", severity="Medium", confidence="Medium",
    description="Debug mode is enabled for a web app or ALLOWED_HOSTS accepts every host.",
    recommendation="Read debug flags from the environment (default off) and list explicit hostnames in ALLOWED_HOSTS.",
    why="Debug mode shows stack traces, settings and sometimes an interactive console to anyone who triggers an error.",
    consequence="Information disclosure and, with Flask/Werkzeug's debugger, possible remote code execution.",
    vulnerable_example="app.run(debug=True)\nALLOWED_HOSTS = [\"*\"]",
    safe_example="app.run(debug=os.environ.get(\"APP_DEBUG\") == \"1\")\nALLOWED_HOSTS = [\"example.com\"]",
    references=("https://cwe.mitre.org/data/definitions/489.html", "https://flask.palletsprojects.com/en/latest/debugging/"),
    equivalents=("B201",),
    positive=("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n", "ALLOWED_HOSTS = ['*']\n"),
    negative=("app.run(debug=False)\n", "ALLOWED_HOSTS = ['example.com']\n", "logger.run(debug=True)\n"),
    skip_in_tests=True,
)
def check_debug_config(ctx, rule_):
    for call in ctx.calls():
        flag = ctx.kwarg(call, "debug")
        qual = ctx.call_name(call) or ""
        if isinstance(flag, ast.Constant) and flag.value is True and ctx.method_name(call) == "run" and (
            "app" in qual.lower() or "flask" in qual.lower() or "socketio" in qual.lower() or "server" in qual.lower()
        ):
            yield hit_for(call, severity="Medium", confidence="High", status="Confirmed",
                          detail="debug=True is passed to run().",
                          suggested_fix={"old": "debug=True", "new": "debug=False"})
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ALLOWED_HOSTS" for t in node.targets):
            if isinstance(node.value, (ast.List, ast.Tuple)) and any(isinstance(e, ast.Constant) and e.value == "*" for e in node.value.elts):
                yield hit_for(node, severity="Medium", confidence="High", status="Confirmed", detail='ALLOWED_HOSTS contains "*".',
                              title="ALLOWED_HOSTS accepts every host")


@rule(
    id="CG033", name="Service bound to all network interfaces", category="Sensitive Data", severity="Low", confidence="Medium",
    description="A server or socket binds to 0.0.0.0, making it reachable from every network the machine is attached to.",
    recommendation="Bind to 127.0.0.1 for local-only services, or make the host configurable and restrict access with a firewall or authentication.",
    why="Binding to 0.0.0.0 exposes the service beyond the local machine, which may not be intended.",
    consequence="Development servers and internal tools become reachable by other hosts on the network.",
    vulnerable_example="app.run(host=\"0.0.0.0\")",
    safe_example="app.run(host=os.environ.get(\"APP_HOST\", \"127.0.0.1\"))",
    references=("https://cwe.mitre.org/data/definitions/605.html",),
    equivalents=("B104",),
    positive=("app.run(host='0.0.0.0')\n", "import socket\ns = socket.socket()\ns.bind(('0.0.0.0', 80))\n"),
    negative=("app.run(host='127.0.0.1')\n", "x = '0.0.0.0'\n"),
    skip_in_tests=True,
)
def check_bind_all(ctx, rule_):
    for call in ctx.calls():
        method = ctx.method_name(call)
        host = ctx.kwarg(call, "host")
        if method in {"run", "serve", "listen"} and isinstance(host, ast.Constant) and host.value == "0.0.0.0":
            yield hit_for(call, detail="host='0.0.0.0' makes the service reachable from other machines.")
        elif method == "bind" and call.args and isinstance(call.args[0], ast.Tuple):
            elts = call.args[0].elts
            if elts and isinstance(elts[0], ast.Constant) and elts[0].value in ("0.0.0.0", ""):
                yield hit_for(call, detail="The socket is bound to all interfaces.")
