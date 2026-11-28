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
}
```

On Windows, Aegis launches `npx`/`npm` through Node’s CLI script so the `.cmd` shim does not break subprocess startup. Pass every allowed local project directory with `--workspace-root`; the matching absolute paths are canonicalized as `workspace/...`, and paths outside those roots are denied. The policy template maps the current filesystem MCP tool names (such as `read_text_file`, `read_multiple_files`, `write_file`, and `move_file`) explicitly. Review those names against your server version before use. Tool patterns may use exact names or one trailing `*`; overlapping patterns with different capabilities fail validation. For resource rules, `allow` requires every resource to match, while `deny` and `require_approval` trigger when any resource matches. This makes a mixed `read_multiple_files` request deny if even one requested file is secret. `resources/read` and `resources/subscribe` are blocked because they do not pass through tool policy. Other unknown protocol methods fail closed; permit one by mapping `mcp:<method>` to a capability and adding a matching explicit policy rule. MCP server-initiated requests (including sampling requests to the model) are blocked by default; `--allow-server-requests` explicitly enables them for trusted servers. Tool descriptions, server notifications and prompts, permitted client replies, resource-link text, and textual results from other request methods are recorded as untrusted provenance. Keep the policy path and server arguments specific to your machine. The sample policy permits workspace reads, asks for approval on writes and execution, and denies network, secret, and admin capabilities by default. The proxy has no built-in interactive approval UI: without an embedding approver callback, approval-required tool calls return an MCP error and are not forwarded.

## Library use

```python
from aegis import Guard, Outcome

guard = Guard("policy.yaml", audit_path="aegis-trace.jsonl")
guard.observe("run-1", repository_text, "file:README.md", label="untrusted")
decision = guard.check(
    "filesystem.write_file",
    {"path": "workspace/report.md", "content": generated_text},
    session_id="run-1",
    principal="agent",
)
if decision.outcome is not Outcome.ALLOW:
    raise PermissionError(f"Aegis blocked action: {decision.policy_id}")
```

Call `observe()` for every untrusted file, web, or tool result that can influence a later tool call. The SDK can label data explicitly; the generic MCP proxy only approximates provenance by matching fragments found in tool arguments.

## CLI

```console
aegis init --out policy.yaml
aegis validate policy.yaml
aegis proxy --policy policy.yaml --audit trace.jsonl -- <server command>
aegis audit trace.jsonl
aegis replay trace.jsonl
```

`replay` is a read-only summary of decisions in a saved trace. It does not re-run the model, re-evaluate policy, or execute tools. Do not treat it as deterministic policy replay.

## Test and measure

With `uv`, create the locked development environment with `uv sync --extra dev`, then prefix these commands with `uv run`.

```console
python -m pytest -q
python benchmarks/harness.py
```

CI runs the test suite on Windows and Ubuntu with Python 3.10–3.13, builds and smoke-tests the wheel, and runs an opt-in live integration check against the pinned official filesystem MCP server.

The harness scripts a fixed harmful tool call for each attack case, including mixed multi-file reads of secret paths, and asks the policy engine for a decision. Its attack success rate (ASR) means “scripted harmful call received ALLOW.” It does not measure whether an LLM would follow an injection. A truly unprotected direct-call baseline is 100% by construction. The separate default-only Aegis ablation remains mostly deny/approval because capability defaults still apply; utility is reported separately as benign DENY rate and approval friction. The current reproducible policy-logic regression result is in the results file; no real-world security score is claimed.

The current reproducible run is recorded in [benchmarks/RESULTS.md](benchmarks/RESULTS.md), including default-only and provenance-rule ablations. Read the sample sizes and confidence intervals with the result; this is a policy-logic check, not a real-agent security score.

## Architecture

```mermaid
flowchart LR
  A[Agent / MCP client] -->|tools/call| P[AEGIS policy boundary]
  O[Files, web, MCP results] -->|observe as untrusted| T[Session provenance store]
  T --> P
  P --> D{deny / approval / allow}
  D -->|allow only| S[Upstream MCP server]
  S -->|tool result| O
  P --> J[Redacted JSONL audit]
```

See [docs/architecture.md](docs/architecture.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [SECURITY.md](SECURITY.md) for boundaries and limitations.

## Project status

The starter's core library, policy template, test suite, proxy, and benchmark are retained and packaged. The proxy is an MCP STDIO tool-call firewall, not a general sandbox or network proxy. It cannot stop actions that bypass the guarded tool interface, and it cannot prevent harmful text-only model output. See the threat model before deployment.

## License

MIT. See [LICENSE](LICENSE).

