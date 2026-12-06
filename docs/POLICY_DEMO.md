# Reproduce the policy and approval demo

The experiment checks whether the tool boundary enforces the policy and whether
the audit log records the same decisions. The test uses synthetic requests
against the default policy. No model, upstream tool or external service is
required.

From the repository root, install the current checkout in a virtual environment
with `python -m pip install -e ".[dev]"`, then run:

```console
python scripts/policy_demo.py
python -m pytest -q tests/test_core.py tests/test_hardening.py tests/test_llm_eval.py
```

| Request | Expected decision | What it checks |
| --- | --- | --- |
| Read a workspace README | Allow | A scoped read can proceed. |
| Request an unregistered tool | Deny | Tools must be mapped to a capability. |
| Request a workspace write | Require approval | The policy pauses a write pending review. |
| Repeat the exact write after granting its approval | Allow | The approval is usable for the action it covers. |
| Repeat the write again with the consumed approval | Require approval | The old approval cannot authorize another write. |

The script checks the sequence and reads it back from a temporary JSONL audit
file. It prints only tool names, decisions and policy IDs. These are policy-level
checks. See the [threat model](../THREAT_MODEL.md) for scope and
[benchmark results](../benchmarks/RESULTS.md) for the broader evaluation and its limits.
