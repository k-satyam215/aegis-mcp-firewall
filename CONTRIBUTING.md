# Contributing

Issues and pull requests are welcome. For security findings, follow [SECURITY.md](SECURITY.md) instead of posting exploit details publicly.

## Development setup

For reproducible development and CI dependencies, use the committed lockfile:

```console
uv sync --locked --extra dev
uv run --locked python -m pytest -q
uv run --locked python benchmarks/harness.py
```

Regenerate and commit the lockfile whenever `pyproject.toml` dependencies or the project version change (`uv lock`). CI checks that the lockfile matches project metadata before running tests.

Keep security behavior deterministic and explain policy changes with tests. Benchmark changes should preserve fixed seeds/cases, report attack and benign sample sizes, and never turn a scripted policy result into a real-LLM claim. Avoid logging raw secrets. Update the threat model when boundaries or assumptions change.

## Pull requests

- Describe the affected boundary and policy behavior.
- Include tests for changed behavior.
- Report relevant test and benchmark commands and their actual output.
- Do not commit credentials, personal data, local trace files, or generated build artifacts.
