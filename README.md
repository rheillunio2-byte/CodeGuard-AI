# CodeGuard AI

A Streamlit tool that statically analyses Python code for security problems and explains each finding in plain language. Local analysis works with no account and no API key. Gemini review is optional and only runs when you ask for it.

> Code you scan is **parsed, never executed**. CodeGuard AI does not use `exec()`/`eval()` on analysed code and does not import it.

## Screenshots

| Scan results | Finding explained |
|---|---|
| ![Scan results](images/scan-results.png) | ![Finding detail](images/finding-detail.png) |

| Code and suggested fixes | Dashboard |
|---|---|
| ![Code fixes](images/code-fixes.png) | ![Dashboard](images/dashboard.png) |

![History](images/history.png)

## Features

- **29 custom AST rules** (`CG001`–`CG073`): code execution, command and SQL injection, template injection, hardcoded secrets and known token formats, unsafe deserialization (pickle, YAML, numpy/torch), path traversal, insecure temp files, unsafe archive extraction, weak hashes/ciphers/TLS, insecure randomness, debug settings, and a few quality checks.
- **Import-alias resolution and light taint tracking.** `from os import system as s; s(cmd)` is caught, and `int()`, `shlex.quote()` or `os.path.basename()` clear taint. Findings carry a severity, a separate **confidence** and a status (Confirmed / Possible), so a hint is not presented as a proven bug.
- **Bandit and Ruff integration** (optional toggles). Results are merged with the custom rules; duplicates are folded into one finding with a "corroborated by" list. Test-file asserts and import-only noise are downgraded.
- **Explanations**: each finding shows what was found, where (with highlighted context), why it matters, impact, how to fix it, references, and a vulnerable/safer example.
- **Inputs**: pasted code, `.py` files, or a ZIP project (read in memory, never extracted to disk).
- **Suggested fixes**: a few deterministic one-line fixes (`yaml.load`→`yaml.safe_load`, `verify=False`→`True`, `debug=True`→`False`) and optional Gemini fix suggestions. Both are shown as an editable *suggestion* with a side-by-side / unified diff. Your original is never overwritten.
- **Scan history, comparison and dashboard**: local SQLite history (findings only, no source code), compare two scans (new / fixed / unchanged), charts by severity, category, tool and trend.
- **Exports**: CSV, JSON and PDF.
- **Suppressions**: `# codeguard: ignore[CG001]` or `# nosec` on a line. Suppressed counts are reported.
- **Optional Gemini review** with streaming output, model selection and an "AI-generated, not verified" label.

## Install

```bash
git clone https://github.com/rheillunio2-byte/CodeGuard-AI.git
cd CodeGuard-AI/CodeGuardAI_Improved/CodeGuardAI

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Requires Python 3.10+ (tested on 3.13).

## Run

```bash
streamlit run app.py
```

Open the URL Streamlit prints (usually http://localhost:8501).

## Configure Gemini (optional)

```bash
cp .env.example .env     # then edit .env
```

| Variable | Default | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | none | Enables AI review. Without it the app runs static analysis only. |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model name; can also be picked in the UI. |
| `GEMINI_TIMEOUT_SECONDS` | `60` | Request timeout. |
| `CODEGUARD_HISTORY` | `local` | `local` = SQLite file, `session` = memory only. |
| `CODEGUARD_DATA_DIR` | `.codeguard_data` | Where the history database is kept. |

`.env` is git-ignored. The key is never shown in the UI or logs.

## Test

```bash
pip install pytest pypdf
pytest
```

The suite covers each rule (positive and negative snippets), the analyzer, external tools, ZIP safety, redaction, AI error handling (with mocked clients, no network), reports, history and the Streamlit app flow. `tests/fixtures/vulnerable_app.py` is intentionally insecure and is only ever read as text.

## Security and privacy

- **Untrusted input.** Uploads are size-limited (8 MB upload, 5 MB archive, 2000 entries, 200 `.py` files, 20 MB expanded, compression-ratio check). ZIPs with path traversal, absolute paths, symlinks, duplicate names, encrypted entries or bombs are rejected. Nothing is written to disk during extraction.
- **Bandit/Ruff** run on a private temp directory with a fixed command line and a filtered environment; the directory is removed afterwards.
- **Secrets.** Detected secret values are masked in evidence, context, reports, history and AI prompts. AI replies are scrubbed again for any known secret before being displayed or saved.
- **Gemini.** Nothing is sent unless you tick the consent box and press the button. What is sent is the *redacted* code plus finding summaries. Google's terms apply to that data.
- **History** stores scan metadata and findings (secrets redacted), never source code. It is a plain local file; on a shared or hosted deployment all visitors would share it, so set `CODEGUARD_HISTORY=session` there.
- Pasted code is shown back to you in the editor and diff views unchanged; evidence, context snippets, exports and AI prompts are the redacted versions.

## Project layout

```
CodeGuardAI_Improved/CodeGuardAI/
├── app.py                 # Streamlit entry point
├── analyzer.py            # compatibility facade (analyze_code)
├── ai_reviewer.py         # Gemini integration
├── codeguard/
│   ├── rules/             # custom rules, one module per category
│   ├── engine.py          # runs rules, suppression, dedupe
│   ├── context.py         # AST helpers, alias + taint tracking
│   ├── external.py        # Bandit / Ruff runners
│   ├── scanner.py         # single-file and project scans
│   ├── archive.py         # safe ZIP/upload handling
│   ├── models.py redact.py diffing.py fixes.py
│   └── history.py analytics.py reports.py
├── ui/                    # Streamlit views and components
└── tests/
```

## Adding a rule

Add a function to a module in `codeguard/rules/` and register it:

```python
@rule(id="CG0xx", name="...", category="...", severity="High", confidence="Medium",
      description="...", recommendation="...", why="...", consequence="...",
      vulnerable_example="...", safe_example="...", references=("https://cwe.mitre.org/...",),
      positive=("code that must be flagged",), negative=("code that must not be",))
def check_something(ctx, rule_):
    for call in ctx.calls():
        if ctx.call_name(call) == "dangerous.function":
            yield hit_for(call, evidence=ctx.snippet(call))
```

The `positive` and `negative` snippets are run automatically by `tests/test_rules.py`.

## Limitations

- Static analysis only: it cannot prove that code is exploitable and it will miss issues that depend on runtime behaviour. "Possible" findings need a human decision.
- Python only. Taint tracking is intra-function and approximate; it does not follow data across modules or through classes.
- Suggested fixes are limited to a few safe rewrites; Gemini suggestions are unverified (syntax is checked, behaviour is not).
- Bandit and Ruff are optional and must be installed (they are in `requirements.txt`).
- History is single-user local storage with no authentication.
- Fonts load from Google Fonts when online; otherwise system fonts are used.
- Not a replacement for code review, dependency scanning or a penetration test.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the terms in [LICENSE](LICENSE).
