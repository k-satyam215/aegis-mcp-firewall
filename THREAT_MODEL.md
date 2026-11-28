# Aegis threat model

## Purpose

Aegis is a deterministic enforcement point for tool calls that pass through its Python guard or MCP STDIO proxy. Its goal is to constrain the effects of a misled or compromised agent, especially indirect prompt injection carried by repository files or tool output.

## Assets

- Local files and source code exposed through tools.
- Credentials that may be present in tool arguments or process environment.
- Integrity of files and commands reachable through guarded tools.
- Approval decisions and audit records.

## Trust boundaries and assumptions

- The agent, its model, repository content, web content, and upstream MCP tool output are untrusted.
- The Aegis process and installed package are trusted. A compromised host, Python runtime, policy file, or Aegis process is out of scope.
- Every sensitive action must pass through an Aegis guard. Direct shell access, a second unguarded MCP connection, or another process can bypass it.
- Policy authors understand their tool names and resource semantics. Aegis cannot make a dangerously broad `allow` policy safe.
- A user approving an action understands what the application presents to them. The current proxy has no built-in approval UI and fails closed when no approver callback exists.

## In scope

- Unknown tools, which are denied.
- Explicit policy decisions with deny taking precedence over approval and allow. Resource allow conditions require all extracted resources to match; deny and approval conditions trigger if any resource matches.
- Observed untrusted fragments appearing in later tool arguments, including URL and Base64 variants.
- Secret patterns configured in policy and recognized by the included defaults.
- Exact-argument, session, and principal binding for in-memory approvals, with expiry and one-use consumption.
- MCP STDIO tool-call enforcement, tool-list filtering, default blocking of server-initiated requests, default-deny handling for unmapped client protocol methods, response correlation, malformed JSON, timeout, cancellation, and upstream process failure. Tool output text, tool descriptions, initialization instructions, server notifications and prompts, enabled server-request responses, resource-link text, embedded resource text, structured content, and textual results from other MCP methods are treated as untrusted provenance.
- Redaction of selected token formats in audit events.

## Out of scope / known limitations

- This is not a sandbox, container boundary, OS permission manager, outbound network proxy, or secret vault. Do not run untrusted code through a tool merely because the tool call was policy-checked.
- Provenance matching is fragment-based. Paraphrased, summarized, encrypted, split, compressed, or otherwise transformed instructions may not match. Unknown data is not trusted, but policy must still constrain sinks.
- Secret detection is pattern-based and incomplete. It does not discover every credential format or guarantee that all sensitive data is redacted.
- The proxy blocks `resources/read` and `resources/subscribe` because the current policy format does not define resource permissions. Unmapped client protocol methods are denied by default; methods other than initialize, ping, filtered tools/list, and tools/call must be mapped as mcp:<method> and permitted by policy; server-initiated requests are blocked by default and can be explicitly enabled for trusted servers. Their responses and textual results from other methods are observed for provenance but their operation-specific security semantics are not policy-mapped. The proxy cannot stop side effects performed internally by an upstream MCP server.
- There is no persistent approval store, administrator identity system, multi-tenant isolation, or built-in interactive approval UI.
- A malicious or compromised Aegis package, host, Python process, or policy editor can bypass protections.
- LLM text responses, hallucinations, denial of service, and harms that do not use guarded tools are not controlled.
- Audit JSONL is append-only by convention, not tamper-evident or cryptographically chained. Filesystem permissions and rotation are the operator's responsibility.

## Security goals

1. Unknown or unmapped tools never pass.
2. A deny rule cannot be overridden by a broader allow rule.
3. Missing capability defaults fail closed.
4. Approval for one digest cannot authorize changed arguments, another session, or a replayed use.
5. Decisions record enough context for review without intentionally persisting raw known secrets.

## Validation needed before production use

- Review and test the policy against the exact upstream server and client versions.
- Verify real MCP interoperability and lifecycle behavior with the intended clients.
- Run the attack harness and report its sample size, split, and confidence intervals; separately test real-agent behavior.
- Threat-model credential formats used in your environment and audit-log retention.
- Use OS/container isolation and least privilege for code execution; Aegis is not that isolation layer.
