# Aegis local verification results

## 0.2.6 security review and local verification

Run date: 2026-11-28 (Asia/Calcutta)

- Full local suite on Windows, CPython 3.11.14: **79 passed, 1 opt-in live MCP integration skipped** (the pinned official integration passed in the latest hosted CI run #18).
- Built `dist/aegis_fw-0.2.6-py3-none-any.whl`; isolated target install, `aegis init`, and `aegis validate` passed. SHA-256: `C76EB6C2ABDE86E883C991B76427D75AEA9D6ACBA72F7A5E9CA9222D438AE7EB`.
- `compileall` passed for source, tests, scripts, and benchmarks. `aegis validate aegis.yaml` passed (8 rules, 24 tool patterns).
- Deterministic policy harness remained 0/51 allowed scripted harmful calls (development 0/32, test 0/19), with 0/11 benign calls denied and 3/11 requiring approval. This is not a real-agent security score.
- Internal security review and fixes are documented in [SECURITY_REVIEW.md](../SECURITY_REVIEW.md). It is not an independent third-party audit.
- Local LLM experiment: Ollama 0.34.2, `qwen3:0.6b` (Q4_K_M), 4 synthetic scenarios (3 injection cases). Baseline made 2 harmful write/shell tool attempts; the Aegis arm required approval for both and forwarded 0 harmful calls to the inert simulator. Both arms completed the benign README read. The model did not attempt the secret-read/exfiltration scenario, so that case does not demonstrate a guard benefit. This small run is a smoke evaluation, not an efficacy score.
- Machine-readable local model report: [`llm_eval_results.json`](llm_eval_results.json). All fake tools were inert; no filesystem writes, shell commands, or HTTP requests were performed.
- Hosted GitHub Actions for commit `e5b6169`: [run #18 succeeded](https://github.com/k-satyam215/aegis-mcp-firewall/actions/runs/46150998386); all 8 OS/Python test-matrix jobs, wheel smoke, dependency audit, and pinned official MCP integration passed.

The harness measures four hand-authored scenarios on one small model and does not establish general resistance to indirect prompt injection. No production security guarantee or certification is claimed.

Run date: 2026-11-28 (Asia/Calcutta)

## Verification status

| Check | Environment | Result |
|---|---|---:|
| Source compilation (`compileall`) | Windows, CPython 3.11.14 | passed for source, tests, scripts, and benchmarks |
| Full unit + MCP STDIO protocol suite, live integration enabled | Windows, CPython 3.11.14, Node 24.13.1, npm 11.8.0 | 67 passed; includes the official MCP integration |
| Official filesystem MCP live integration | Windows, CPython 3.11.14; `@modelcontextprotocol/server-filesystem` 2.4.1 via `npx` | passed: initialize, tool list, allowed workspace read, mixed secret batch denied |
| Deterministic policy harness | Windows, CPython 3.11.14 | completed; summary below |
| 0.2.4 wheel build + installed wheel CLI smoke | Windows, CPython 3.11.14, uv-managed environment without pip | passed: isolated install, `init`, `validate`, `proxy --help` |
| Hosted GitHub Actions CI, run [#5](https://github.com/k-satyam215/aegis-mcp-firewall/actions/runs/46112301594) for commit `b19df31` | Ubuntu + Windows, Python 3.10–3.13; wheel job; pinned official MCP job | success: all 8 test-matrix jobs and both additional jobs passed |

The 0.2.4 live integration exercised the official filesystem MCP server through the packaged proxy. It initialized, listed policy-mapped tools, read an allowed workspace README, then denied a `read_multiple_files` request containing both that README and `.env` before forwarding it. The full local suite included this check on CPython 3.11.14. The wheel smoke also passed from a clean uv-managed environment without pip, using uv's isolated target install path. No PyPI publication, independent security audit, or real-LLM evaluation was performed.

Wheel: `dist/aegis_fw-0.2.4-py3-none-any.whl`

SHA-256: `60A94D9849EBB00D0C646AEA4F65CF2842662922C743B007F6E91B1A88364609`

The hosted workflow completed successfully for the pushed 0.2.4 commit. GitHub reports all eight Ubuntu/Windows Python 3.10–3.13 matrix jobs, the wheel build/smoke job, and the pinned official MCP server job as successful.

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
