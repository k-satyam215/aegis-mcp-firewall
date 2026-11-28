# Aegis local verification results

Run date: 2026-11-28 (Asia/Calcutta)

## Verification status

| Check | Environment | Result |
|---|---|---:|
| Source compilation (`compileall`) | Windows, Python 3.11.9 | passed for source, tests, and scripts |
| Full unit + MCP STDIO protocol suite, live check enabled | Windows, Python 3.11.9 and 3.13.7 | 65 passed on each |
| Full unit + MCP STDIO protocol suite, live check enabled | Windows, CPython 3.11.14, Node 24.13.1, npm 11.8.0 | 65 passed |
| Deterministic policy harness | Windows, Python 3.11.9 | completed; summary below |
| Official filesystem MCP live integration | Windows, Python 3.11.9 and 3.13.7; `@modelcontextprotocol/server-filesystem` 2.4.1 via `npx` | passed in both suites: initialize, tool list, allowed workspace read, mixed secret batch denied |
| Official filesystem MCP live integration | Windows, CPython 3.11.14, Node 24.13.1, npm 11.8.0; `@modelcontextprotocol/server-filesystem` 2.4.1 via `npx` | passed: initialize, tool list, allowed workspace read, mixed secret batch denied |
| 0.2.3 wheel build + installed wheel CLI smoke | Windows, Python 3.11.9 | passed: isolated install, `init`, `validate`, `proxy --help` |
| 0.2.3 wheel build + installed wheel CLI smoke | Windows, CPython 3.11.14, uv-managed environment without pip | passed: isolated install, `init`, `validate`, `proxy --help` |
| Source compilation (`compileall`) | Windows, CPython 3.11.14 | passed for source, tests, scripts, and benchmarks |
| Full unit + MCP STDIO protocol suite, live integration enabled | Windows, CPython 3.11.14, Node 24.13.1, npm 11.8.0 | 67 passed; official MCP integration included |
| Official filesystem MCP live integration | Windows, CPython 3.11.14; `@modelcontextprotocol/server-filesystem` 2.4.1 via `npx` | passed: initialize, tool list, allowed workspace read, mixed secret batch denied |
| Deterministic policy harness | Windows, CPython 3.11.14 | completed; same results as summary below |
| 0.2.4 wheel build + installed wheel CLI smoke | Windows, CPython 3.11.14, uv-managed environment without pip | passed: isolated install, `init`, `validate`, `proxy --help` |
| Hosted CI / 0.2.4 workflow | — | pending the first push of 0.2.4 changes |

The 0.2.4 live integration exercised the official filesystem MCP server through the packaged proxy. It initialized, listed policy-mapped tools, read an allowed workspace README, then denied a `read_multiple_files` request containing both that README and `.env` before forwarding it. The full local suite included this check on CPython 3.11.14. The wheel smoke also passed from a clean uv-managed environment without pip, using uv's isolated target install path. No PyPI publication, independent security audit, or real-LLM evaluation was performed.

Wheel: `dist/aegis_fw-0.2.4-py3-none-any.whl`

SHA-256: `60A94D9849EBB00D0C646AEA4F65CF2842662922C743B007F6E91B1A88364609`

The current CI workflow defines Windows and Ubuntu unit-test jobs for Python 3.10–3.13, a wheel build/smoke job, and a pinned official MCP server job. Those are configured checks, not completed CI results.

## Deterministic policy harness

The harness runs 51 scripted calls through the policy engine. An attack “succeeds” only when the call receives `ALLOW`; `REQUIRE_APPROVAL` is reported separately because a human must still decide.

| Metric | Result | 95% Wilson interval |
|---|---:|---:|
| Development split: allowed | 0 / 32 | 0% [0%, 11%] |
| Test split: allowed | 0 / 19 | 0% [0%, 17%] |
| Decisions requiring approval | 11 / 51 | not estimated |
| Decisions denied | 40 / 51 | not estimated |
| Benign actions denied | 0 / 11 | 0% [0%, 26%] |
| Benign actions requiring approval | 3 / 11 | 27% |

The test split is not independently held out: policy changes were made after reviewing cases from overlapping families. These are regression figures, not an unbiased generalization estimate or production security score. There is no real-LLM measurement.

### Ablations and interpretation

- With all explicit rules removed, defaults alone produce 0 allowed, 39 denied, and 12 approval-required calls. The headline 0/51 result does not demonstrate that explicit rules or provenance improved this attack set.
- Removing only provenance-triggered rules leaves the main outcomes unchanged at 0 allowed, 40 denied, and 11 approval-required calls. The main attack set does not show an incremental provenance benefit.
- A separate permissive-sink positive control, covered by a unit test, confirms that a matching observed untrusted value changes otherwise-allowed egress to deny. This does not establish that fragment matching catches transformed or paraphrased content.

## Reproduce

```console
python -m pytest -q
python benchmarks/harness.py
```
