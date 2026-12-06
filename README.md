# Aegis


**A deterministic policy firewall for MCP tools and AI agents.** Aegis evaluates tool calls at the boundary, tracks where untrusted text came from, and writes a redacted JSONL audit trail. It does not depend on model cooperation.


> Status: research prototype. The policy engine and newline-delimited MCP STDIO proxy have unit and protocol tests, including a live check against the official filesystem MCP server 2.4.1. The project has not been independently audited or published to PyPI. Treat the benchmark as a deterministic policy-logic test, not a real-LLM security result.


## What it does


- Maps tool names to capabilities and denies unknown tools.
- Evaluates YAML policy with deterministic precedence: deny, approval, allow, then capability default.
- Tracks exact, URL-decoded, and Base64 variants of observed untrusted output; unknown values are never promoted to trusted.
- Binds approvals to a canonical action digest, session, principal, expiry, and one-time use.
- Proxies MCP over STDIO, filters tools not declared in policy, blocks server-initiated requests by default, and handles concurrent replies, timeouts, cancellation, malformed input, and upstream failure. It observes tool descriptions, initialization instructions, server notifications and prompts, permitted client replies, resource-link text, and textual MCP results as untrusted provenance. Client methods other than initialization, ping, filtered tool listing, and policy-checked tool calls are denied unless explicitly allowed through an `mcp:<method>` capability and policy rule. The current verification results are in the results report.
- Writes redacted JSONL decision events and includes a deterministic attack harness with dev/test splits and Wilson intervals.


## Quick start

Run the [reproducible policy demo](docs/POLICY_DEMO.md) to see allow, deny, and one-time approval decisions in the audit log.

For the complete install, client configuration, safe first-run, and troubleshooting walkthrough, see the [Aegis user guide](docs/USER_GUIDE.md).

Requires Python 3.10+. From this directory:


```console
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -e '.[dev]'
aegis init --out policy.yaml
aegis validate policy.yaml
```


To protect a local MCP server, set the command in your MCP client to `aegis` and pass arguments like:


```json
{
  "command": "aegis",
  "args": ["proxy", "--policy", "C:/path/to/policy.yaml", "--workspace-root", "C:/path/to/project", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:/path/to/project"]
