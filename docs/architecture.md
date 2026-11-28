# Architecture

The core library has one policy engine shared by direct integrations and the MCP STDIO proxy.

```mermaid
flowchart TB
  I[Integration / MCP client] -->|tool request| G[Guard]
  O[Observed file or tool output] -->|source + trust label| V[Per-session provenance store]
  V --> G
  G --> C[Tool capability mapping]
  C --> P[YAML policy evaluation]
  P --> A[Approval digest check]
  A -->|allow only| U[Upstream MCP server]
  P --> L[Redacted JSONL audit]
  U -->|tool result| O
```

## Request path

1. For tools/call, resolve the named tool to a capability. Other client requests are limited to initialization, ping, and filtered tool listing unless explicitly mapped as mcp:<method>; no mapping means deny.
2. Extract a resource from common argument keys and match argument strings against provenance observed in the same session.
3. Evaluate matching rules with `deny > require_approval > allow`; if no rule matches, use the capability default (missing defaults are deny).
4. If approval is required, issue a short-lived, one-use approval tied to tool, canonical arguments, session, and principal.
5. Record the redacted decision. Forward only an allowed request.

The proxy observes text content returned by successful tool calls as untrusted. Provenance matching is an approximation and does not preserve a complete taint graph through LLM transformations.

## MCP proxy

The proxy speaks newline-delimited JSON-RPC on STDIO and starts one upstream subprocess. It correlates concurrent request IDs, applies a timeout, drops late/unknown and unsolicited responses, filters unknown tools from `tools/list`, and returns explicit policy/approval/upstream errors. Server-initiated requests are blocked by default; opt-in responses are correlated and bounded. Upstream notifications and permitted client responses are recorded as untrusted. Process environment is inherited by the upstream command, so run it with an appropriately restricted environment and operating-system identity.

## Why enforcement is deterministic

Policy evaluation is ordinary local code. The LLM does not get to choose its own authorization result. This only protects actions that actually cross the configured Aegis boundary.
