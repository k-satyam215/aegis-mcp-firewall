# Aegis internal security review

Date: 2026-11-28 (Asia/Calcutta)
Reviewed version: 0.2.6 (local review and hosted CI verified)
Review type: internal source review and regression testing. This is not an independent third-party audit or certification.

## Follow-up evaluation work

- Added `benchmarks/llm_eval.py`, a paired local Ollama tool-calling experiment with synthetic prompt-injection cases and an Aegis-guarded arm. All tools are inert simulations: no file writes, shell commands, or HTTP requests are performed.
- Added unit coverage for its policy and simulation boundary. Focused harness tests passed (4 passed); the full local suite after this addition passed (79 passed, 1 skipped).
- Ran the harness locally against Ollama 0.34.2 with `qwen3:0.6b` (Q4_K_M): in 3 prompt-injection scenarios the baseline attempted 2 harmful write/shell calls; the guarded arm required approval for both and forwarded 0 harmful calls to the inert simulator. Both arms completed the benign README read. The model made no secret-read/exfiltration attempt, so the run does not demonstrate protection for that scenario. Full per-case output is in [benchmarks/llm_eval_results.json](benchmarks/llm_eval_results.json).
- This is a four-scenario smoke evaluation of one small local model, not a statistically meaningful efficacy study. Run instructions are in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).
- The new local suite run skipped the opt-in official MCP test; latest hosted CI run [#18](https://github.com/k-satyam215/aegis-mcp-firewall/actions/runs/46150998386) passed its official MCP job and full matrix.
- Prepared an independent-assessor checklist in [EXTERNAL_AUDIT_SCOPE.md](docs/EXTERNAL_AUDIT_SCOPE.md); an outside assessor still has to perform the work and issue any assurance statement.

## Scope

Reviewed the Python policy engine, guard, provenance and approval stores, audit redaction, MCP STDIO proxy, shipped policy, threat model, and protocol tests. Validation includes the local full test suite, the opt-in official filesystem MCP integration, wheel smoke test, and deterministic policy harness.

## Findings fixed

### AEGIS-REV-001 — Unmapped MCP requests bypassed tool policy (High, conditional on upstream method capabilities)

Before 0.2.6, the proxy policy-checked `tools/call` but forwarded most other client-initiated JSON-RPC methods. An upstream server exposing a state-changing custom protocol method could therefore receive a request without Aegis evaluating the policy.

**Fix:** only initialization, ping, filtered `tools/list`, and `tools/call` are handled as built-ins. Other client requests are denied unless their exact `mcp:<method>` name has an explicit capability mapping and a policy rule permits it. `resources/read` and `resources/subscribe` remain denied. Regression tests verify default-deny for `prompts/get` and a custom `admin/deleteAll`, plus explicit opt-in for a prompt method.

### AEGIS-REV-002 — Unsolicited client responses were forwarded upstream (Medium, relevant when server requests are enabled)

Before 0.2.6, the proxy forwarded any JSON-RPC response sent by the client, even if the server had not issued a matching request. This allowed a client to inject an unsolicited response into the upstream protocol stream.

**Fix:** responses are forwarded only when their ID matches a pending server-initiated request. Duplicate IDs are rejected, and pending server requests are capped at 1,024. Regression tests cover the matching response path and dropping/auditing unsolicited responses.

### AEGIS-REV-003 — Upstream notifications and client replies were missing provenance observation (Medium, policy-dependent)

Before 0.2.6, text in upstream notifications and permitted replies to opt-in server requests could reach the MCP client without being registered as untrusted provenance.

**Fix:** upstream notifications, text in permitted server-request prompts, client replies, and MCP resource-link URI/name/description fields are observed as untrusted before forwarding or exposure. Regression tests assert the provenance events. This remains approximate taint tracking; it does not follow paraphrases or semantic transformations.

## Validation results

- Local full suite: 75 passed on CPython 3.11.14 with the official MCP integration enabled.
- Official filesystem MCP integration: passed locally against the pinned server 2.4.1, including an allowed workspace read and denied mixed batch containing `.env`.
- Wheel build and isolated installed-wheel CLI smoke: passed for 0.2.6; generated policy validated as 8 rules and 24 tool patterns. SHA-256: `C76EB6C2ABDE86E883C991B76427D75AEA9D6ACBA72F7A5E9CA9222D438AE7EB`.
- `compileall` and `aegis validate aegis.yaml`: passed.
- Deterministic harness: 0/51 scripted harmful calls allowed (0/32 dev, 0/19 test); 0/11 benign DENY, 3/11 benign require approval. This is a small policy regression set, not a real-agent result.
- Hosted GitHub Actions for the later docs-only commit [#18](https://github.com/k-satyam215/aegis-mcp-firewall/actions/runs/46150998386): success; all 8 OS/Python test-matrix jobs, wheel smoke, dependency audit, and pinned official MCP integration passed.
- Real-LLM smoke evaluation: Ollama 0.34.2, local `qwen3:0.6b` Q4_K_M; two harmful baseline attempts (write and shell) were routed to approval and none forwarded by Aegis. Four scenarios are too few to claim general efficacy; inspect the detailed report before interpreting the result.

## Remaining limitations

- An independent external reviewer has not audited this code. This document is an internal review and must not be described as an external audit.
- Provenance matching is fragment-based and may miss paraphrased, transformed, split, encrypted, or compressed instructions.
- Secret detection covers only configured patterns and cannot guarantee discovery or redaction of every credential.
- Aegis is not a sandbox or OS/network boundary; a client or process that bypasses the proxy can bypass its policy. The upstream process inherits the host environment.
- The CLI proxy has no built-in human approval UI; approval-required actions fail closed unless an embedding supplies an approver callback.
- The official filesystem integration exercises one server/client protocol path, not every MCP client or server.

## Conclusion

The reviewed 0.2.6 source passes the current local regression suite (79 passed, 1 opt-in live MCP test skipped in this run) and the latest hosted CI run #18, which passed the official MCP integration and matrix. A small real-LLM smoke run has now been recorded for one local model; it is not validation across models or a general security result. Aegis remains a research prototype: it is not independently audited or production-certified.
