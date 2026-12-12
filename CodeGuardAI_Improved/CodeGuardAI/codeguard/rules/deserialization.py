"""Unsafe deserialization rules (CG040-CG042)."""
from __future__ import annotations

import ast

from .base import Hit, graded, hit_for, rule

CWE_502 = "https://cwe.mitre.org/data/definitions/502.html"
PICKLE_CALLS = {
    "pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads", "_pickle.load", "_pickle.loads",
    "dill.load", "dill.loads", "marshal.load", "marshal.loads", "shelve.open", "jsonpickle.decode",
    "pandas.read_pickle", "pandas.io.pickle.read_pickle",
}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


def _bump(conf: str) -> str:
    return "Medium" if conf == "Low" else conf


@rule(
    id="CG040", name="Unsafe deserialization (pickle family)", category="Deserialization", severity="High", confidence="Medium",
    description="pickle, marshal, dill, shelve or similar loaders can execute code embedded in the data.",
    recommendation="Never unpickle data from an untrusted source. Use JSON (or another data-only format) and validate the structure.",
    why="Pickle is a small program that rebuilds objects, and it can call any function while doing so. Loading it means running it.",
    consequence="Remote code execution when the data comes from a user, a network, or a file others can modify.",
    vulnerable_example="import pickle\n\ndef load(blob):\n    return pickle.loads(blob)",
    safe_example="import json\n\ndef load(blob):\n    return json.loads(blob)",
    references=(CWE_502, "https://docs.python.org/3/library/pickle.html#restricting-globals"),
    equivalents=("B301", "B302"),
    positive=("import pickle\ndef f(b):\n    return pickle.loads(b)\n", "import pickle\nd = pickle.load(open('x.pkl', 'rb'))\n",
              "from pickle import loads as L\nL(input())\n"),
    negative=("import pickle\nb = pickle.dumps({'a': 1})\n", "import json\njson.loads(x)\n", "# pickle.loads(x)\n"),
)
def check_pickle(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) in PICKLE_CALLS:
            arg = ctx.arg(call, 0, "file")
            sev, conf, status, detail = graded(ctx, arg, call, "High", "serialized data")
            conf = _bump(conf)
            if isinstance(arg, ast.Call) and ctx.call_name(arg) in {"open", "io.open"} and arg.args and ctx.is_safe_value(arg.args[0]):
                sev, conf, status = "Medium", "Medium", "Possible"
                detail = "Data is loaded from a fixed local file; this is only safe if nobody else can modify that file."
            yield hit_for(call, severity=sev, confidence=conf, status=status, detail=detail)


@rule(
    id="CG041", name="Unsafe YAML loading", category="Deserialization", severity="High", confidence="High",
    description="yaml.load() without SafeLoader, or yaml.unsafe_load()/full_load(), can construct arbitrary Python objects.",
    recommendation="Use yaml.safe_load() (or Loader=yaml.SafeLoader) for any data that is not fully trusted.",
    why="YAML supports tags that create Python objects and call functions. The default loaders honour them.",
    consequence="A crafted YAML document can execute code on the machine that parses it.",
    vulnerable_example="import yaml\n\nconfig = yaml.load(text, Loader=yaml.Loader)",
    safe_example="import yaml\n\nconfig = yaml.safe_load(text)",
    references=(CWE_502, "https://pyyaml.org/wiki/PyYAMLDocumentation"),
    equivalents=("B506",),
    positive=("import yaml\ny = yaml.load(s)\n", "import yaml\ny = yaml.load(s, Loader=yaml.Loader)\n", "import yaml\ny = yaml.unsafe_load(s)\n",
              "import yaml\ny = yaml.load(s, Loader=yaml.FullLoader)\n"),
    negative=("import yaml\ny = yaml.safe_load(s)\n", "import yaml\ny = yaml.load(s, Loader=yaml.SafeLoader)\n", "import yaml\ny = yaml.load(s, yaml.CSafeLoader)\n"),
)
def check_yaml(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        if qual not in {"yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all"}:
            continue
        loader = ctx.kwarg(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
        loader_name = ctx.qualname(loader).split(".")[-1] if loader is not None and ctx.qualname(loader) else ""
        if qual in {"yaml.load", "yaml.load_all"} and loader_name in SAFE_YAML_LOADERS:
            continue
        data = ctx.arg(call, 0, "stream")
        sev, conf, status, detail = graded(ctx, data, call, "High", "YAML input")
        conf = "High" if conf in ("Low", "Medium") and qual != "yaml.full_load" else conf
        if qual in {"yaml.full_load", "yaml.full_load_all"} or loader_name == "FullLoader":
            sev = "Medium" if sev in ("High", "Critical") else sev
            detail += " FullLoader is safer than Loader but has had code-execution bypasses."
        fix = None
        seg = ast.get_source_segment(ctx.source, call.func) or ""
        if qual == "yaml.load" and loader is None and seg:
            fix = {"old": seg + "(", "new": seg.replace("load", "safe_load") + "("}
        yield hit_for(call, severity=sev, confidence=conf, status="Confirmed" if conf == "High" else status, detail=detail, suggested_fix=fix)


@rule(
    id="CG042", name="Model/array loader that allows pickle", category="Deserialization", severity="Medium", confidence="Medium",
    description="numpy.load(allow_pickle=True), torch.load() without weights_only=True, or joblib.load() can run code from the file.",
    recommendation="Only load files you created or verified. Use weights_only=True (PyTorch), allow_pickle=False (NumPy), or a safe format such as safetensors/npz.",
    why="These loaders use pickle internally for some file types.",
    consequence="A malicious model or data file can execute code when it is opened.",
    vulnerable_example="import torch\n\nmodel = torch.load(path)",
    safe_example="import torch\n\nmodel = torch.load(path, weights_only=True)",
    references=(CWE_502, "https://pytorch.org/docs/stable/generated/torch.load.html"),
    equivalents=("B614",),
    positive=("import numpy as np\nd = np.load(p, allow_pickle=True)\n", "import torch\nm = torch.load(p)\n", "import joblib\nm = joblib.load(p)\n"),
    negative=("import numpy as np\nd = np.load(p)\n", "import torch\nm = torch.load(p, weights_only=True)\n"),
)
def check_model_loaders(ctx, rule_):
    for call in ctx.calls():
        qual = ctx.call_name(call)
        if qual == "numpy.load":
            flag = ctx.kwarg(call, "allow_pickle")
            if isinstance(flag, ast.Constant) and flag.value is True:
                yield hit_for(call, status="Confirmed", confidence="High", detail="allow_pickle=True is set explicitly.")
        elif qual == "torch.load":
            flag = ctx.kwarg(call, "weights_only")
            if not (isinstance(flag, ast.Constant) and flag.value is True):
                yield hit_for(call, detail="weights_only=True is not set.",
                              suggested_fix=None)
        elif qual in {"joblib.load"}:
            yield hit_for(call, confidence="Low", severity="Low", detail="joblib uses pickle; only load files from trusted sources.")
