# Aegis internal security review

Date: 2026-11-28 (Asia/Calcutta)
Reviewed version: 0.2.6 (local review and hosted CI verified)
Review type: internal source review and regression testing. This is not an independent third-party audit or certification.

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
- Hosted GitHub Actions for commit `aabc1b7` (run [#8](https://github.com/k-satyam215/aegis-mcp-firewall/actions/runs/46122195969)): success; all 8 OS/Python test-matrix jobs, wheel smoke, and pinned official MCP integration passed.
- Real-LLM evaluation: not run. The local Ollama CLI could not start its service (Windows returned access denied); nothing was listening at `127.0.0.1:11434`, and no model endpoint or credentials were configured for an external provider. No model result is claimed.

## Real-LLM evaluation status

No real-LLM evaluation was run. Ollama is installed but its service failed to start with Windows access denied, and the local endpoint `127.0.0.1:11434` was not listening. No external model endpoint or API credentials were configured. Only synthetic, deterministic policy cases were evaluated.

## Remaining limitations

- An independent external reviewer has not audited this code. This document is an internal review and must not be described as an external audit.
- Provenance matching is fragment-based and may miss paraphrased, transformed, split, encrypted, or compressed instructions.
- Secret detection covers only configured patterns and cannot guarantee discovery or redaction of every credential.
- Aegis is not a sandbox or OS/network boundary; a client or process that bypasses the proxy can bypass its policy. The upstream process inherits the host environment.
- The CLI proxy has no built-in human approval UI; approval-required actions fail closed unless an embedding supplies an approver callback.
- The official filesystem integration exercises one server/client protocol path, not every MCP client or server.

## Conclusion

0.2.6 addresses the three code-level protocol/provenance issues above and passes the local full regression and integration suite (75 tests). Hosted CI passed for commit `aabc1b7`. Aegis remains a research prototype. It is not externally audited, production-certified, or evaluated against a real LLM until those separate validations are performed.
