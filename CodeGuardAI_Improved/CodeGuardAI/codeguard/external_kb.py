"""Beginner-friendly explanations and classification for Bandit and Ruff rules.

CodeGuard's own rules carry their explanations on the rule object. Bandit and
Ruff only supply a one-line message, so the most common IDs are explained here;
anything else falls back to a generic template built from the tool's message.
"""
from __future__ import annotations

from typing import Dict, Tuple

# ---------------------------------------------------------------- Bandit
# id -> (title, category, severity override, why, consequence, fix, vulnerable, safe)
BANDIT_KB: Dict[str, Tuple[str, str, str, str, str, str, str, str]] = {
    "B113": ("HTTP request without a timeout", "Code Quality", "",
             "By default `requests` waits forever for a response.",
             "A slow or malicious server can hang your program (denial of service).",
             "Always pass timeout=, for example timeout=10.",
             "requests.get(url)", "requests.get(url, timeout=10)"),
    "B310": ("URL open with unvalidated scheme", "Injection", "",
             "urllib.urlopen() accepts file:// and custom schemes in addition to http(s).",
             "Attackers can make the program read local files or reach internal services (SSRF).",
             "Check that the URL scheme is http or https (and that the host is allowed) before opening it.",
             "urllib.request.urlopen(user_url)",
             "if urlparse(user_url).scheme not in ('http', 'https'):\n    raise ValueError('bad scheme')\nurllib.request.urlopen(user_url, timeout=10)"),
    "B314": ("XML parser vulnerable to XML attacks", "Injection", "",
             "The standard library XML parsers can be abused with entity expansion ('billion laughs') and external entities.",
             "Denial of service or disclosure of local files when parsing untrusted XML.",
             "Use the defusedxml package for any XML that comes from outside your system.",
             "import xml.etree.ElementTree as ET\nET.fromstring(data)", "from defusedxml import ElementTree as ET\nET.fromstring(data)"),
    "B320": ("XML parser vulnerable to XML attacks", "Injection", "",
             "lxml and other parsers can resolve external entities.",
             "File disclosure or denial of service when parsing untrusted XML.",
             "Use defusedxml or disable entity resolution in the parser.", "", ""),
    "B104": ("Binding to all interfaces", "Sensitive Data", "", "Binding to 0.0.0.0 exposes the service on every network interface.",
             "The service becomes reachable from other machines.", "Bind to 127.0.0.1 unless remote access is intended.", "", ""),
    "B112": ("try/except/continue hides errors", "Code Quality", "", "Errors are caught and skipped silently.",
             "Failures go unnoticed.", "Catch a specific exception and log it.", "", ""),
    "B403": ("Importing pickle", "Deserialization", "Informational", "The pickle module can execute code when loading data.",
             "Only a risk if untrusted data is unpickled.", "Prefer JSON; if you use pickle, only load data you created.", "", ""),
    "B404": ("Importing subprocess", "Command Execution", "Informational",
             "Importing subprocess is not a vulnerability; it only signals that commands may be run.",
             "Risk depends on how subprocess is called (see command-execution findings).",
             "Pass commands as lists and validate any user input used in them.", "", ""),
    "B603": ("subprocess call: check the arguments", "Command Execution", "Informational",
             "subprocess without shell=True is the recommended form, but the arguments still need to come from a trusted source.",
             "Only a problem if untrusted data reaches the argument list.",
             "Keep arguments fixed or validate them against an allow-list.", "", ""),
    "B607": ("Process started with a partial path", "Command Execution", "Informational",
             "The executable is found through PATH rather than a full path.",
             "A malicious program earlier in PATH could be run instead.", "Use the full path of the executable where practical.", "", ""),
    "B311": ("Standard random generator used", "Cryptography", "Informational",
             "random is fine for games and simulations but not for secrets. CodeGuard's CG061 reports the security-relevant cases.",
             "Only a risk if the value protects something (tokens, passwords, keys).",
             "Use the secrets module for security-sensitive values.", "", ""),
    "B101": ("assert statement", "Code Quality", "Informational", "Assertions are removed when Python runs with -O.",
             "Only a risk if the assert enforces validation or security checks (see CG073).", "Use explicit exceptions for validation.", "", ""),
    "B105": ("Possible hardcoded password", "Sensitive Data", "", "A string assigned to a password-like name may be a real credential.",
             "Anyone with the source can use it.", "Load secrets from the environment or a secret manager.", "", ""),
    "B324": ("Weak hash function", "Cryptography", "", "MD5 and SHA-1 are broken for security use.",
             "Forgeable signatures and crackable password hashes.", "Use SHA-256 or a password hashing function.", "", ""),
    "B608": ("Possible SQL injection", "Injection", "", "SQL text appears to be built by string formatting.",
             "Attackers could change the query.", "Use parameterized queries.", "", ""),
    "B701": ("Jinja2 autoescape disabled", "Injection", "", "Without autoescape, user text can contain HTML/JavaScript.",
             "Cross-site scripting (XSS).", "Enable autoescape.", "", ""),
    "B609": ("Wildcard injection", "Command Execution", "", "A shell wildcard (*) is expanded by the shell and may match attacker-named files such as '--checkpoint-action=...'.",
             "Unexpected options reach tar/rsync/chown.", "Avoid wildcards in shell commands or pass explicit file lists.", "", ""),
}

# Bandit test_id -> category when not in BANDIT_KB
BANDIT_CATEGORY = {
    "B102": "Code Execution", "B307": "Code Execution", "B103": "File & Path", "B108": "File & Path", "B306": "File & Path",
    "B202": "File & Path", "B106": "Sensitive Data", "B107": "Sensitive Data", "B201": "Sensitive Data", "B110": "Code Quality",
    "B301": "Deserialization", "B302": "Deserialization", "B506": "Deserialization", "B614": "Deserialization",
    "B303": "Cryptography", "B304": "Cryptography", "B305": "Cryptography", "B323": "Cryptography", "B501": "Cryptography",
    "B502": "Cryptography", "B503": "Cryptography", "B504": "Cryptography", "B505": "Cryptography", "B507": "Cryptography",
    "B601": "Command Execution", "B602": "Command Execution", "B604": "Command Execution", "B605": "Command Execution",
    "B606": "Command Execution", "B308": "Injection", "B610": "Injection", "B611": "Injection", "B702": "Injection", "B703": "Injection",
}
BANDIT_IMPORT_INFO = {f"B4{n:02d}" for n in range(1, 25)}

# ---------------------------------------------------------------- Ruff
# code -> (severity, title, why, consequence, fix)
RUFF_KB: Dict[str, Tuple[str, str, str, str, str]] = {
    "F821": ("Medium", "Undefined name", "The name is used but never defined or imported in this scope.",
             "The line raises NameError when it runs, crashing the program or skipping a code path.", "Define or import the name, or fix the typo."),
    "F401": ("Informational", "Unused import", "The imported module or name is never used.",
             "Slows startup slightly and hides which dependencies are really needed.", "Remove the import (or use it)."),
    "F841": ("Low", "Unused variable", "A variable is assigned but never read.",
             "Often a sign of a typo or logic error, e.g. computing a result and forgetting to use it.", "Remove the assignment or use the value."),
    "F811": ("Low", "Redefinition of unused name", "A function, class or import is defined twice; the first is silently replaced.",
             "The earlier definition can never be called.", "Rename or remove the duplicate."),
    "B006": ("Medium", "Mutable default argument", "A list/dict/set default is created once and shared by every call.",
             "Data leaks between calls, causing surprising bugs.", "Use None as the default and create the object inside the function."),
    "B904": ("Low", "raise without `from` inside except", "Re-raising a different exception hides the original cause.",
             "Tracebacks lose context, making debugging harder.", "Use `raise NewError(...) from exc` (or `from None`)."),
    "B007": ("Low", "Unused loop variable", "The loop variable is never used in the body.", "May indicate a logic mistake.", "Rename it `_` if intentionally unused."),
    "B008": ("Low", "Function call in default argument", "The call runs once at definition time, not on every call.",
             "Unexpected shared state or stale values.", "Use None and call the function inside the body."),
    "E711": ("Low", "Comparison to None with ==", "`== None` can be overridden by custom __eq__.", "Wrong results for objects with unusual equality.", "Use `is None` / `is not None`."),
    "E712": ("Low", "Comparison to True/False with ==", "Comparing booleans with == is redundant.", "Slightly misleading code.", "Use `if x:` or `if not x:`."),
    "E741": ("Informational", "Ambiguous variable name", "Names l, O and I look like digits.", "Harder to read; easy to mistype.", "Use a descriptive name."),
    "E722": ("Low", "Bare except", "A bare `except:` catches everything, including KeyboardInterrupt.", "Hides bugs.", "Catch specific exceptions."),
    "E401": ("Informational", "Multiple imports on one line", "PEP 8 recommends one import per line.", "Readability only.", "Split the import."),
    "E402": ("Informational", "Import not at top of file", "Imports are expected at the top of the module.", "Readability; can hide circular-import issues.", "Move the import to the top."),
}
RUFF_SEVERITY_DEFAULT = "Low"
