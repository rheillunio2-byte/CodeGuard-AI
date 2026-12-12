"""File and path security rules (CG050-CG053)."""
from __future__ import annotations

import ast

from ..context import TAINT_PARAM, TAINT_SOURCE
from .base import Hit, hit_for, rule

CWE_22 = "https://cwe.mitre.org/data/definitions/22.html"
# Sinks that read/write/serve a path. Parameter-level taint is only reported for
# sinks where a caller-controlled path is a classic traversal pattern.
PATH_SINKS_ALWAYS = {"open", "io.open", "pathlib.Path", "pathlib.PurePath", "os.listdir", "os.scandir"}
PATH_SINKS_STRICT = {
    "os.path.join", "os.remove", "os.unlink", "os.rmdir", "shutil.rmtree", "shutil.copy", "shutil.copy2",
    "shutil.copyfile", "shutil.move", "flask.send_file", "os.rename", "os.replace",
}
VALIDATORS = {"os.path.realpath", "os.path.abspath", "os.path.commonpath", "os.path.commonprefix", "werkzeug.utils.secure_filename", "secure_filename", "os.path.basename"}
VALIDATOR_METHODS = {"resolve", "is_relative_to", "relative_to"}


def _validated_in_scope(ctx, node) -> bool:
    scope = ctx.scope_of(node)
    for call in ast.walk(scope):
        if isinstance(call, ast.Call):
            if ctx.call_name(call) in VALIDATORS or ctx.method_name(call) in VALIDATOR_METHODS:
                return True
    return False


@rule(
    id="CG050", name="Possible path traversal", category="File & Path", severity="Medium", confidence="Medium",
    description="A file path is built from untrusted input and used to open, serve, copy or delete a file.",
    recommendation="Resolve the final path and verify it stays inside the intended directory (os.path.realpath + commonpath, or Path.resolve().is_relative_to()). For uploads, use secure_filename().",
    why="Input such as '../../etc/passwd' climbs out of the folder you meant to use, because the operating system follows the '..' parts.",
    consequence="Attackers can read, overwrite or delete files outside the intended directory (configuration, keys, source code).",
    vulnerable_example="import os\n\ndef download(name):\n    return open(os.path.join(UPLOAD_DIR, name), 'rb')",
    safe_example="import os\n\ndef download(name):\n    path = os.path.realpath(os.path.join(UPLOAD_DIR, name))\n    if os.path.commonpath([path, UPLOAD_DIR]) != UPLOAD_DIR:\n        raise ValueError('invalid path')\n    return open(path, 'rb')",
    references=(CWE_22, "https://owasp.org/www-community/attacks/Path_Traversal"),
    positive=(
        "import os\ndef f(n):\n    return open(os.path.join('/data', n))\n",
        "def f():\n    p = input()\n    return open(p).read()\n",
        "import os\ndef f(n):\n    os.remove(n)\n",
    ),
    negative=(
        "import os\ndef f(n):\n    p = os.path.realpath(os.path.join('/data', n))\n    return open(p)\n",
        "import os\ndef f(n):\n    return open(os.path.join('/data', os.path.basename(n)))\n",
        "def f():\n    return open('config.json').read()\n",
        "def f(path):\n    return open(path).read()\n",
    ),
)
def check_path_traversal(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        strict = qual in PATH_SINKS_STRICT
        if qual not in PATH_SINKS_ALWAYS and not strict:
            continue
        levels = [(ctx.taint_of(a, call), a) for a in list(call.args[:2]) if not isinstance(a, ast.Starred)]
        if not levels:
            continue
        level, arg = max(levels, key=lambda pair: pair[0])
        if ctx.is_safe_value(arg) or level == 0:
            continue
        if level == TAINT_PARAM and not strict:
            continue
        if _validated_in_scope(ctx, call):
            continue
        if level == TAINT_SOURCE:
            yield hit_for(call, severity="High", confidence="Medium", detail="The path includes untrusted input and no path validation was found in this function.")
        else:
            yield hit_for(call, severity="Low", confidence="Low", detail="The path includes a function parameter and no path validation was found in this function.")


@rule(
    id="CG051", name="Insecure temporary file", category="File & Path", severity="Medium", confidence="High",
    description="tempfile.mktemp() or a fixed path under /tmp is used for temporary data.",
    recommendation="Use tempfile.NamedTemporaryFile(), tempfile.mkstemp() or tempfile.TemporaryDirectory(), which create the file safely.",
    why="mktemp() only picks a name; another process can create a file or symlink with that name before you open it (a race condition).",
    consequence="Attackers on the same machine can redirect writes to sensitive files or read your temporary data.",
    vulnerable_example="import tempfile\n\npath = tempfile.mktemp()\nopen(path, 'w').write(data)",
    safe_example="import tempfile\n\nwith tempfile.NamedTemporaryFile('w') as handle:\n    handle.write(data)",
    references=("https://cwe.mitre.org/data/definitions/377.html", "https://docs.python.org/3/library/tempfile.html#tempfile.mktemp"),
    equivalents=("B306", "B108"),
    positive=("import tempfile\np = tempfile.mktemp()\n", "f = open('/tmp/report.txt', 'w')\n", "from tempfile import mktemp\nmktemp()\n"),
    negative=("import tempfile\nf = tempfile.NamedTemporaryFile()\n", "import tempfile\nd = tempfile.mkdtemp()\n", "x = 'tmp'\n"),
)
def check_insecure_tmp(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        if qual in {"tempfile.mktemp", "os.tmpnam", "os.tempnam"}:
            yield hit_for(call, severity="Medium", confidence="High", status="Confirmed", detail=f"{qual}() is inherently racy.")
        elif qual in {"open", "io.open", "pathlib.Path"} and call.args:
            arg = call.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith(("/tmp/", "/var/tmp/")):
                yield hit_for(call, severity="Medium" if qual != "pathlib.Path" else "Low", confidence="Medium",
                              detail="A predictable path in a shared temporary directory is used.")


@rule(
    id="CG052", name="Archive extraction without validation", category="File & Path", severity="Medium", confidence="Medium",
    description="extractall() or shutil.unpack_archive() unpacks an archive without checking member paths.",
    recommendation="For tar files use extractall(path, filter='data') (Python 3.12+) or validate each member. For zip files check total size and member count.",
    why="Archive entries can name paths like '../../.bashrc' or be symbolic links pointing outside the folder ('Zip Slip').",
    consequence="Files are written outside the extraction folder, overwriting code or configuration, or a small archive expands into gigabytes (decompression bomb).",
    vulnerable_example="import tarfile\n\nwith tarfile.open(upload) as tar:\n    tar.extractall('/srv/data')",
    safe_example="import tarfile\n\nwith tarfile.open(upload) as tar:\n    tar.extractall('/srv/data', filter='data')",
    references=("https://cwe.mitre.org/data/definitions/22.html", "https://docs.python.org/3/library/tarfile.html#extraction-filters"),
    equivalents=("B202",),
    positive=("import tarfile\nt = tarfile.open('a.tar')\nt.extractall('out')\n", "import tarfile\nwith tarfile.open('a.tar') as t:\n    t.extractall('out')\n",
              "import shutil\ndef f(p):\n    shutil.unpack_archive(p, 'out')\n"),
    negative=("import tarfile\nt = tarfile.open('a.tar')\nt.extractall('out', filter='data')\n", "import tarfile\nt = tarfile.open('a.tar')\nt.extractall('out', members=safe)\n",
              "class A:\n    def extractall(self):\n        pass\nA().extractall()\n"),
)
def check_archive_extract(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        if qual == "shutil.unpack_archive" and ctx.kwarg(call, "filter") is None:
            yield hit_for(call, detail="shutil.unpack_archive() does not check member paths unless filter= is given.", confidence="Low")
            continue
        if ctx.method_name(call) == "extractall" and isinstance(call.func, ast.Attribute):
            origin = ctx.resolve_name(call.func.value)
            origin_name = ctx.call_name(origin) if isinstance(origin, ast.Call) else ctx.qualname(origin)
            if not origin_name or not origin_name.startswith(("tarfile.", "zipfile.")):
                continue
            if origin_name.startswith("tarfile."):
                if ctx.kwarg(call, "filter") is None and ctx.kwarg(call, "members") is None and len(call.args) < 2:
                    yield hit_for(call, detail="tarfile.extractall() without filter= or members= can write outside the target directory.")
            elif ctx.kwarg(call, "members") is None and len(call.args) < 2:
                yield hit_for(call, severity="Low", confidence="Low",
                              detail="zipfile sanitizes '..' paths, but archive size and file count are not limited (decompression bomb).")


@rule(
    id="CG053", name="Overly permissive file permissions", category="File & Path", severity="Medium", confidence="High",
    description="A file or directory is made writable by every user (for example chmod 0o777 or umask(0)).",
    recommendation="Use the narrowest mode that works, e.g. 0o600 for private files and 0o755 for directories.",
    why="World-writable files can be changed by any account on the machine.",
    consequence="Other users or compromised processes can modify your files, scripts or configuration.",
    vulnerable_example="import os\n\nos.chmod(path, 0o777)",
    safe_example="import os\n\nos.chmod(path, 0o600)",
    references=("https://cwe.mitre.org/data/definitions/732.html",),
    equivalents=("B103",),
    positive=("import os\nos.chmod('f', 0o777)\n", "import os\nos.umask(0)\n", "import os\nos.makedirs('d', mode=0o777)\n"),
    negative=("import os\nos.chmod('f', 0o600)\n", "import os\nos.chmod('f', 0o755)\n", "import os\nos.umask(0o077)\n"),
)
def check_permissions(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        mode = None
        if qual in {"os.chmod", "os.fchmod", "os.lchmod"}:
            mode = ctx.arg(call, 1, "mode")
        elif qual in {"os.mkdir", "os.makedirs"}:
            mode = ctx.kwarg(call, "mode") or (call.args[1] if len(call.args) > 1 else None)
        elif qual == "os.umask":
            arg = ctx.arg(call, 0, "mask")
            if isinstance(arg, ast.Constant) and arg.value == 0:
                yield hit_for(call, status="Confirmed", detail="umask(0) lets newly created files be world-writable.")
            continue
        if isinstance(mode, ast.Constant) and isinstance(mode.value, int) and mode.value & 0o002:
            yield hit_for(call, status="Confirmed", detail=f"Mode {oct(mode.value)} is writable by all users.")
