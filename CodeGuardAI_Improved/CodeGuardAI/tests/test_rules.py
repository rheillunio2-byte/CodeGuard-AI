"""Every custom rule is tested from its own positive/negative samples."""
import pytest

from codeguard.engine import analyze_source
from codeguard.rules import REGISTRY

POSITIVE = [(r, i, s) for r in REGISTRY for i, s in enumerate(r.positive)]
NEGATIVE = [(r, i, s) for r in REGISTRY for i, s in enumerate(r.negative)]


def test_rule_ids_are_unique_and_well_formed():
    ids = [r.id for r in REGISTRY]
    assert len(ids) == len(set(ids))
    assert all(i.startswith("CG") and i[2:].isdigit() for i in ids)


@pytest.mark.parametrize("rule", REGISTRY, ids=lambda r: r.id)
def test_every_rule_is_fully_documented(rule):
    for attr in ("name", "description", "severity", "confidence", "category", "recommendation", "why", "consequence"):
        assert getattr(rule, attr), f"{rule.id} missing {attr}"
    assert rule.positive and rule.negative, f"{rule.id} needs positive and negative test cases"
    assert rule.vulnerable_example and rule.safe_example
    assert rule.severity in {"Critical", "High", "Medium", "Low", "Informational"}
    assert rule.confidence in {"High", "Medium", "Low"}
    assert all(ref.startswith("http") for ref in rule.references)


@pytest.mark.parametrize("rule,index,source", POSITIVE, ids=lambda v: v if isinstance(v, int) else getattr(v, "id", "src"))
def test_rule_detects_vulnerable_sample(rule, index, source):
    findings, info = analyze_source(source, "sample.py", rules=[rule])
    assert any(f.rule_id == rule.id for f in findings), f"{rule.id} missed sample {index}"
    assert not info.get("rule_errors")


@pytest.mark.parametrize("rule,index,source", NEGATIVE, ids=lambda v: v if isinstance(v, int) else getattr(v, "id", "src"))
def test_rule_ignores_safe_sample(rule, index, source):
    findings, _ = analyze_source(source, "sample.py", rules=[rule])
    assert not [f for f in findings if f.rule_id == rule.id], f"{rule.id} false positive on sample {index}"


def test_registry_has_all_requested_categories():
    categories = {r.category for r in REGISTRY}
    assert {"Code Execution", "Command Execution", "Injection", "Sensitive Data", "Deserialization", "File & Path", "Cryptography", "Code Quality"} <= categories


def rule_of(rid):
    return next(r for r in REGISTRY if r.id == rid)


def one(source, rid):
    findings, _ = analyze_source(source, "m.py", rules=[rule_of(rid)])
    return [f for f in findings if f.rule_id == rid]


# ------------------------------------------------------------ line numbers
def test_line_numbers_are_exact():
    src = "import os\n\n\ndef f(x):\n    y = 1\n    os.system('echo ' + x)\n"
    (f,) = one(src, "CG010")
    assert f.line == 6 and "os.system" in f.evidence


def test_multiline_call_reports_first_line_and_range():
    src = "import subprocess\nsubprocess.run(\n    'ls ' + input(),\n    shell=True,\n)\n"
    (f,) = one(src, "CG011")
    assert (f.line, f.end_line) == (2, 5)


def test_sql_built_in_variable_reports_execute_line_and_related_line():
    src = "def f(c, n):\n    q = 'SELECT * FROM t WHERE a = ' + n\n    c.execute(q)\n"
    (f,) = one(src, "CG020")
    assert f.line == 3 and f.related_lines == [2]


# ------------------------------------------------------------ AST vs regex
def test_ast_ignores_comments_and_strings():
    src = "# eval(x)\ns = 'os.system(x)'\ndoc = '''\nexec(y)\n'''\n"
    assert not one(src, "CG001") and not one(src, "CG002") and not one(src, "CG010")


def test_import_aliases_are_resolved():
    assert one("from os import system as run\nrun(input())\n", "CG010")
    assert one("import subprocess as sp\nsp.call(input(), shell=True)\n", "CG011")
    assert one("import yaml as y\ny.load(s)\n", "CG041")


def test_method_named_like_a_builtin_is_not_flagged():
    assert not one("class A:\n    def eval(self): pass\nA().eval()\nmodel.eval()\n", "CG001")


# ------------------------------------------------------------ severity / confidence
def test_eval_severity_depends_on_where_the_data_comes_from():
    literal = one("eval('1 + 1')\n", "CG001")[0]
    param = one("def f(x):\n    eval(x)\n", "CG001")[0]
    source = one("eval(input())\n", "CG001")[0]
    assert (literal.severity, literal.confidence) == ("Low", "High")
    assert (param.severity, param.confidence) == ("High", "Medium")
    assert (source.severity, source.confidence, source.status) == ("Critical", "High", "Confirmed")


def test_taint_follows_local_assignments_and_sanitizers():
    tainted = "def f():\n    a = input()\n    b = 'x ' + a\n    eval(b)\n"
    clean = "def f():\n    a = int(input())\n    eval('x ' + str(a))\n"
    assert one(tainted, "CG001")[0].severity == "Critical"
    assert one(clean, "CG001")[0].severity != "Critical"


def test_severity_is_not_always_high():
    sev = {f.severity for r in REGISTRY for s in r.positive for f in analyze_source(s, "m.py", rules=[r])[0]}
    assert {"Critical", "High", "Medium", "Low"} <= sev | {"Critical"}
    assert len(sev) >= 3


def test_confidence_is_independent_from_severity():
    secret = one("password = 'Sup3r-S3cret-pw!'\n", "CG030")[0]
    weak = one("password = 'hunter22'\n", "CG030")[0]
    assert secret.severity == weak.severity == "High"
    assert secret.confidence == "High" and weak.confidence == "Medium"


def test_hardcoded_secret_in_test_file_is_downgraded():
    findings, _ = analyze_source("password = 'Sup3r-S3cret-pw!'\n", "tests/test_login.py", rules=[rule_of("CG030")])
    assert findings[0].severity == "Low" and findings[0].confidence == "Low"


def test_md5_context_changes_severity():
    pw = one("import hashlib\ndef hash_password(p):\n    return hashlib.md5(p.encode())\n", "CG060")[0]
    cache = one("import hashlib\nkey = hashlib.md5(b'x').hexdigest()\ncache_key = 1\n", "CG060")[0]
    checksum = one("import hashlib\ndef file_checksum(d):\n    return hashlib.md5(d).hexdigest()\n", "CG060")[0]
    assert pw.severity == "High" and checksum.severity == "Informational" and cache.severity in {"Low", "Informational"}


def test_random_only_flagged_for_secret_like_values():
    assert not one("import random\nscore = random.randint(1, 100)\n", "CG061")
    assert one("import random\nsession_token = random.getrandbits(64)\n", "CG061")


# ------------------------------------------------------------ evidence & redaction
def test_secret_values_never_appear_in_findings():
    src = "api_key = 'abcde123456XYZ'\nx = 'AKIAQWERTYUIOPASDFGH'\ncfg = {'password': 'zq-test-secret-8841'}\n"
    findings, _ = analyze_source(src, "m.py")
    dump = repr([f.to_dict() for f in findings])
    for secret in ("abcde123456XYZ", "AKIAQWERTYUIOPASDFGH", "zq-test-secret-8841"):
        assert secret not in dump
    assert any("<REDACTED>" in f.evidence for f in findings)


def test_suppression_comments_hide_findings_and_are_counted():
    src = "eval(x)  # codeguard: ignore[CG001]\nexec(y)  # nosec\neval(z)\n"
    findings, info = analyze_source(src, "m.py")
    assert [f.line for f in findings if f.rule_id == "CG001"] == [3]
    assert info["suppressed"] == 2


def test_suppression_inside_string_is_not_honoured():
    findings, _ = analyze_source("eval(x); s = '# nosec'\n", "m.py")
    assert any(f.rule_id == "CG001" for f in findings)


# ------------------------------------------------------------ robustness
def test_syntax_error_becomes_a_finding_not_a_crash():
    findings, info = analyze_source("def broken(:\n    pass\n", "bad.py")
    assert [f.rule_id for f in findings] == ["CG000"] and info["parse_error"]["line"] == 1


def test_nul_bytes_do_not_crash():
    findings, info = analyze_source("x = 1\x00\n", "nul.py")
    assert findings and findings[0].rule_id == "CG000"


def test_a_crashing_rule_does_not_stop_the_scan():
    from codeguard.rules.base import Rule

    def boom(ctx, rule):
        raise RuntimeError("bug")

    broken = Rule(id="CG999", name="x", description="x", severity="Low", confidence="Low", category="x", recommendation="x", why="x",
                  consequence="x", vulnerable_example="x", safe_example="x", check=boom)
    findings, info = analyze_source("eval(x)\n", "m.py", rules=[broken, rule_of("CG001")])
    assert any(f.rule_id == "CG001" for f in findings) and info["rule_errors"]


def test_unreachable_code_cases():
    assert one("def f():\n    return 1\n    x = 2\n", "CG072")[0].line == 3
    assert not one("def f(x):\n    if x:\n        return 1\n    return 2\n", "CG072")
    assert not one("def f():\n    for i in r:\n        if i:\n            break\n        continue\n    return 1\n", "CG072")
