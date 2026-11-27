# Contributing

Issues and pull requests are welcome. For security findings, follow [SECURITY.md](SECURITY.md) instead of posting exploit details publicly.

## Development setup

```console
python -m venv .venv
# Activate the environment, then:
python -m pip install -e '.[dev]'
python -m pytest -q
python benchmarks/harness.py
```

Keep security behavior deterministic and explain policy changes with tests. Benchmark changes should preserve fixed seeds/cases, report attack and benign sample sizes, and never turn a scripted policy result into a real-LLM claim. Avoid logging raw secrets. Update the threat model when boundaries or assumptions change.

## Pull requests

- Describe the affected boundary and policy behavior.
- Include tests for changed behavior.
- Report relevant test and benchmark commands and their actual output.
- Do not commit credentials, personal data, local trace files, or generated build artifacts.
