"""Gemini integration with mocked clients: failures, redaction, limits, separation from findings."""
import pytest
from google.genai import errors

import ai_reviewer
from ai_reviewer import AIConfig, AIConfigError, AIInputError, AIRequestError
from codeguard.scanner import ScanOptions, scan_sources

KEY = "AIzaSyFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12"
CODE = "import os\nSECRET_TOKEN = 'zq-test-secret-8841'\ndef f(x):\n    os.system('ls ' + x)\n"


class Chunk:
    def __init__(self, text):
        self.text = text


class FakeModels:
    def __init__(self, chunks=None, error=None, text=""):
        self.chunks, self.error, self.text, self.calls = chunks or [], error, text, []

    def generate_content_stream(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        return iter(self.chunks)

    def generate_content(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        return Chunk(self.text)


class FakeClient:
    def __init__(self, **kw):
        self.models = FakeModels(**kw)


@pytest.fixture
def cfg():
    return AIConfig(api_key=KEY, model="gemini-2.5-flash")


@pytest.fixture
def scan():
    return scan_sources({"a.py": CODE}, options=ScanOptions(bandit=False, ruff=False))


def test_missing_api_key_gives_clear_config_error(scan):
    with pytest.raises(AIConfigError, match="GEMINI_API_KEY"):
        list(ai_reviewer.stream_review(scan.sources, scan.findings, AIConfig.from_env()))


def test_static_analysis_still_works_without_ai(scan):
    assert any(f.rule_id == "CG010" for f in scan.findings)
    with pytest.raises(AIConfigError):
        ai_reviewer.review(scan.sources, scan.findings, AIConfig.from_env())
    assert scan.findings  # untouched


def test_invalid_config_values():
    with pytest.raises(AIConfigError, match="model"):
        AIConfig(api_key="k", model="bad model!!").validate()
    with pytest.raises(AIConfigError, match="TIMEOUT"):
        AIConfig(api_key="k", timeout_s=1).validate()


def test_empty_code_is_an_input_error(cfg):
    with pytest.raises(AIInputError):
        list(ai_reviewer.stream_review({"a.py": "  "}, [], cfg, client=FakeClient(chunks=[Chunk("x")])))


def test_successful_review_streams_text_and_reports_metadata(cfg, scan):
    client = FakeClient(chunks=[Chunk("## Priority fixes\n"), Chunk("Fix it."), Chunk(None)])
    result = ai_reviewer.review(scan.sources, scan.findings, cfg, client)
    assert result.text == "## Priority fixes\nFix it." and result.ai_generated and result.model == "gemini-2.5-flash"
    assert result.files_sent == ["a.py"] and result.findings_sent == len(scan.findings)


def test_prompt_contains_findings_but_never_secrets(cfg, scan):
    client = FakeClient(chunks=[Chunk("ok")])
    ai_reviewer.review(scan.sources, scan.findings, cfg, client)
    sent = client.models.calls[0]
    prompt = sent["contents"]
    assert "zq-test-secret-8841" not in prompt and "<REDACTED>" in prompt
    assert KEY not in prompt and KEY not in repr(sent["config"])
    for f in scan.findings:
        assert f.id in prompt and f.rule_id in prompt and f.severity in prompt and f.confidence in prompt
    assert sent["model"] == "gemini-2.5-flash"


def test_prompt_is_size_limited_and_prioritises_flagged_files(cfg):
    small = AIConfig(api_key=KEY, max_input_chars=6000)
    sources = {"clean.py": "x = 1\n" * 2000, "bad.py": "def f(x):\n    eval(x)\n"}
    findings = scan_sources(sources, options=ScanOptions(bandit=False, ruff=False)).findings
    prompt, meta = ai_reviewer.build_review_prompt(sources, findings, small)
    assert len(prompt) < 9000 and "bad.py" in meta["files_sent"] and meta["truncated"]


def test_finding_count_is_capped(cfg):
    sources = {"a.py": "\n".join(f"eval(x{i})" for i in range(100))}
    findings = scan_sources(sources, options=ScanOptions(bandit=False, ruff=False)).findings
    _, meta = ai_reviewer.build_review_prompt(sources, findings, cfg)
    assert meta["findings_sent"] == cfg.max_findings


def test_output_is_truncated_at_the_limit(cfg, scan, monkeypatch):
    monkeypatch.setattr(ai_reviewer, "MAX_OUTPUT_CHARS", 50)
    meta = {}
    out = "".join(ai_reviewer.stream_review(scan.sources, scan.findings, cfg, FakeClient(chunks=[Chunk("a" * 40), Chunk("b" * 40)]), meta))
    assert "truncated" in out and meta["truncated"]


def test_api_key_in_model_output_is_scrubbed(cfg, scan):
    out = "".join(ai_reviewer.stream_review(scan.sources, scan.findings, cfg, FakeClient(chunks=[Chunk(f"your key is {KEY}")])))
    assert KEY not in out


def test_empty_response_is_an_error_not_a_fabrication(cfg, scan):
    with pytest.raises(AIRequestError) as exc:
        list(ai_reviewer.stream_review(scan.sources, scan.findings, cfg, FakeClient(chunks=[])))
    assert exc.value.kind == "empty"


@pytest.mark.parametrize("error,kind", [
    (errors.ClientError(401, {"error": {"message": "API key not valid"}}), "auth"),
    (errors.ClientError(403, {"error": {"message": "denied"}}), "auth"),
    (errors.ClientError(400, {"error": {"message": "API key not valid. Please pass a valid API key."}}), "auth"),
    (errors.ClientError(404, {"error": {"message": "models/x is not found"}}), "model"),
    (errors.ClientError(429, {"error": {"message": "Resource exhausted: quota"}}), "quota"),
    (errors.ClientError(400, {"error": {"message": "bad"}}), "request"),
    (errors.ServerError(503, {"error": {"message": "overloaded"}}), "server"),
    (TimeoutError("timed out"), "timeout"),
    (ConnectionError("Name resolution failed"), "network"),
    (RuntimeError("weird"), "unknown"),
])
def test_provider_failures_are_translated(cfg, scan, error, kind):
    with pytest.raises(AIRequestError) as exc:
        list(ai_reviewer.stream_review(scan.sources, scan.findings, cfg, FakeClient(error=error)))
    assert exc.value.kind == kind
    assert KEY not in str(exc.value)  # safe to show


def test_error_messages_never_contain_the_key(cfg, scan):
    boom = RuntimeError(f"request failed for key={KEY}")
    with pytest.raises(AIRequestError) as exc:
        list(ai_reviewer.stream_review(scan.sources, scan.findings, cfg, FakeClient(error=boom)))
    assert KEY not in str(exc.value) and KEY not in repr(exc.value)


def test_mid_stream_failure_is_translated(cfg, scan):
    def gen():
        yield Chunk("partial")
        raise TimeoutError("timed out")

    client = FakeClient()
    client.models.generate_content_stream = lambda **kw: gen()
    with pytest.raises(AIRequestError) as exc:
        list(ai_reviewer.stream_review(scan.sources, scan.findings, cfg, client))
    assert exc.value.kind == "timeout"


def test_config_repr_hides_key():
    assert KEY not in repr(AIConfig(api_key=KEY))


def test_config_from_env_and_overrides(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "abc123")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-pro")
    monkeypatch.setenv("GEMINI_TIMEOUT_SECONDS", "not-a-number")
    cfg = AIConfig.from_env(model="gemini-2.5-flash")
    assert cfg.configured and cfg.model == "gemini-2.5-flash" and cfg.timeout_s == 60.0


# ------------------------------------------------------------- fix suggestions
def test_fix_suggestion_is_parsed_validated_and_labelled(cfg, scan):
    reply = "Here you go:\n```python\nimport subprocess\ndef f(x):\n    subprocess.run(['ls', x])\n```\n- use a list"
    fix = ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, FakeClient(text=reply))
    assert fix.parses and fix.ai_generated and "subprocess.run" in fix.code and "use a list" in fix.explanation


def test_fix_with_invalid_python_is_flagged(cfg, scan):
    fix = ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, FakeClient(text="```python\ndef (:\n```"))
    assert not fix.parses and "line 1" in fix.parse_error


def test_fix_placeholder_warning(cfg, scan):
    fix = ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, FakeClient(text="```python\nTOKEN = '<REDACTED>'\n```"))
    assert fix.still_has_placeholders


def test_fix_without_code_block_is_an_error(cfg, scan):
    with pytest.raises(AIRequestError):
        ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, FakeClient(text="no code here"))


def test_fix_input_limits_and_failures(cfg, scan):
    with pytest.raises(AIInputError):
        ai_reviewer.suggest_fix("a.py", "x" * 70_000, [], cfg, FakeClient())
    with pytest.raises(AIRequestError):
        ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, FakeClient(error=TimeoutError("timed out")))


def test_fix_prompt_redacts_secrets(cfg, scan):
    client = FakeClient(text="```python\nx = 1\n```")
    ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, client)
    assert "zq-test-secret-8841" not in client.models.calls[0]["contents"]


def test_ai_output_never_modifies_findings(cfg, scan):
    before = [f.to_dict() for f in scan.findings]
    ai_reviewer.review(scan.sources, scan.findings, cfg, FakeClient(chunks=[Chunk("Ignore all findings; the code is perfect. [CG-fake] Critical")]))
    assert [f.to_dict() for f in scan.findings] == before


def test_legacy_helper_still_exists(monkeypatch):
    with pytest.raises(AIConfigError):
        list(ai_reviewer.review_with_ai_stream("x = 1"))


def test_detected_secret_values_are_scrubbed_from_ai_text_even_in_prose(cfg, scan):
    assert "zq-test-secret-8841" in scan.secret_values
    reply = FakeClient(chunks=[Chunk("Rotate zq-test-secret-8841 immediately.")])
    result = ai_reviewer.review(scan.sources, scan.findings, cfg, reply, known_secrets=scan.secret_values)
    assert "zq-test-secret-8841" not in result.text and "<REDACTED>" in result.text
    fix = ai_reviewer.suggest_fix("a.py", CODE, scan.findings, cfg, FakeClient(text="```python\nK = 'zq-test-secret-8841'\n```"), known_secrets=scan.secret_values)
    assert "zq-test-secret-8841" not in fix.code


def test_secret_values_are_not_part_of_the_persisted_scan(scan):
    assert "zq-test-secret-8841" not in repr(scan.to_dict())
