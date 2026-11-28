# Changelog

## 0.2.6 - 2026-11-28

- Deny client-initiated MCP methods outside the handshake, ping, tool listing, and policy-checked tool call unless a `mcp:<method>` capability and allow rule explicitly permit them.
- Drop unsolicited client JSON-RPC responses and correlate responses to explicitly enabled server requests.
- Record upstream notifications, resource-link text, and server-request prompts/replies as untrusted provenance; bound pending server requests.
- Add regression tests for unmapped protocol methods, opt-in prompt access, unsolicited responses, and notification provenance.

## 0.2.5 - 2026-11-28

- Allow the filesystem server's metadata-only `list_allowed_directories` tool through an explicit read rule.
- Bring the generated policy template's secret patterns in sync with the hardened policy, covering modern GitHub, Google, OpenAI-style, Hugging Face, Slack, and AWS credentials.
- Add regression tests for the metadata rule and generated-template secret detection.

## 0.2.4 - 2026-11-28

- Expand policy secret detection and audit redaction to cover AWS temporary IDs, Google API keys, modern hyphenated API keys, GitHub fine-grained tokens, Hugging Face tokens, and Slack tokens.
- Make the installed-wheel smoke check work in clean uv-managed environments without pip and keep its temporary files inside the checkout.
- Revalidated the full Windows suite with the official MCP integration enabled; see `benchmarks/RESULTS.md`.

## 0.2.3 - 2026-11-27

- Default-block server-initiated MCP requests with a trusted-server opt-in; observe tool descriptions, initialization instructions, and other textual MCP results as untrusted provenance.
- Added cross-platform Python 3.10–3.13 CI jobs, isolated wheel smoke, and pinned official MCP integration coverage.
- Verified 65 tests, including live official filesystem MCP integration, on Windows with Python 3.11.9 and 3.13.7; rebuilt and smoke-tested the 0.2.3 wheel. See `benchmarks/RESULTS.md`.

## 0.2.2 - 2026-11-27

- Resolve Windows `npx`/`npm` wrappers to their Node.js CLI entry points so MCP upstreams can launch through `CreateProcess`.
- Verified the real filesystem MCP server over Aegis STDIO: initialize, filtered tool list, absolute workspace read, and mixed secret batch denial.
- Full Windows suite: 60 passed; rebuilt and smoke-tested the release wheel.

## 0.2.1 - 2026-11-27

- Fixed mixed-path secret-read bypass: deny/approval resource rules match any requested resource while allow rules require all resources to match.
- Added path aliases (`filepath`, `target`), URL/resource arguments, multi-file secret cases, and a benign multi-file case.
- Reject conflicting tool patterns during policy validation; constrain patterns to exact names or one trailing wildcard.
- Added CLI validation and a causal provenance rule test; record policy-default and provenance-rule ablations honestly.

## 0.2.0 - 2026-11-27

- Reject unknown policy keys and conflicting tool capabilities; validate every path argument and deny out-of-workspace writes.
- Map current filesystem MCP tool names, support canonicalized absolute workspace roots, and block unmapped resource reads.
- Track embedded and structured tool output as untrusted provenance; fail closed on malformed tool results.
- Bound audit, approval, provenance-session, and per-session state growth; add explicit session cleanup.
- Added regression cases and a provenance positive control; corrected benchmark split claims and approval accounting.

## Unreleased

- Turned the supplied starter into a packaged Python project with a `aegis` CLI entry point and CI workflow.
- Added a read-only trace summary command, contributor/security guidance, architecture notes, and a threat model.
- Expanded the deterministic red-team cases and denied common in-workspace credential files in the sample policy.
- Hardened policy YAML shape checks, provenance storage limits, CLI initialization overwrite behavior, and MCP STDIO request validation, including server-initiated response pass-through.
- Dropped `tools/call` JSON-RPC notifications because they have no response channel for an approval/denial decision.
- The earlier 43-test verification predates the 0.2.0 security changes. Current verification details are in `benchmarks/RESULTS.md`.

No package has been published. The recorded harness run is explicitly limited to scripted policy decisions; it is not a real-LLM evaluation.

