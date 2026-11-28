# Aegis user guide

This guide gets one local MCP server behind Aegis. Begin with a test workspace and read-only calls. Aegis only governs traffic that the MCP client actually routes through its proxy.

## Requirements

- Python 3.10 or newer.
- [`uv`](https://docs.astral.sh/uv/) for installing the unpublished GitHub version, or Python/pip for a source checkout.
- The upstream MCP server's own runtime. For the filesystem example, that means Node.js/npm.
- An MCP client that supports a local STDIO server.

The package is not published on PyPI yet. Install the current GitHub source with `uv`:

```console
uv tool install --from git+https://github.com/k-satyam215/aegis-mcp-firewall aegis-fw
aegis --help
```

After a new upstream change, update the installed tool with:

```console
uv tool upgrade aegis-fw
```

For contributors working from a clone, use the locked development environment instead:

```console
uv sync --locked --extra dev
uv run --locked aegis init --out policy.yaml
```

## Configure a protected filesystem server

1. Make a small test directory and put a harmless text file in it. Do not begin with a directory containing credentials or valuable data.
2. Generate a policy and validate it:

   ```console
   aegis init --out C:/Users/you/aegis-policy.yaml
   aegis validate C:/Users/you/aegis-policy.yaml
   ```

   Review the policy before connecting a client. The sample denies unknown capabilities and common secret-file paths, allows workspace reads, and requires approval for writes and execution. The proxy has no interactive approval UI, so approval-required calls return an error and are not forwarded.

3. In the MCP client's server configuration, add an entry like this and replace every example path with a real absolute path on your machine:

   ```json
   {
     "mcpServers": {
       "aegis-filesystem": {
         "command": "aegis",
         "args": [
           "proxy",
           "--policy", "C:/Users/you/aegis-policy.yaml",
           "--workspace-root", "C:/Users/you/aegis-test-workspace",
           "--audit", "C:/Users/you/aegis-trace.jsonl",
           "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem",
           "C:/Users/you/aegis-test-workspace"
         ]
       }
     }
   }
   ```

   This is the standard MCP STDIO server-entry shape; the exact file that contains `mcpServers` depends on the client. If the client cannot find `aegis`, use the absolute path printed by `where.exe aegis` (Windows) or `which aegis` (macOS/Linux) as `command`. Restart or reload the client after editing its config. Aegis starts the upstream command itself; do not also add that filesystem server as a separate, unguarded entry for the same workflow.

4. Ask the client to list tools, then read the harmless test file. Confirm the call succeeds and appears in the trace. Try reading a common secret filename such as `.env` only in the disposable test workspace; confirm it is denied. Do not test with real credentials.
5. Inspect decisions locally:

   ```console
   aegis audit C:/Users/you/aegis-trace.jsonl
   aegis replay C:/Users/you/aegis-trace.jsonl
   ```

   `replay` only summarizes stored decisions. It does not run the model, re-evaluate policy, or execute tools. Audit events are redacted, but review traces before sharing them.

## Adjusting the policy safely

- Keep the workspace root narrow and explicitly pass every directory the server should access.
- Review the actual tool names exposed by your MCP server and map them deliberately under `tools:`. Unknown tools stay unavailable.
- Start with reads only. Add write/execute rules only after reviewing the resource match and test behavior. The bundled policy's approval outcome is fail-closed because this distribution does not include a human approval interface.
- Do not enable `--allow-server-requests` for an untrusted upstream. Server-initiated requests are blocked by default.
- Avoid putting tokens or credentials in upstream arguments or inherited process environment. The upstream subprocess inherits Aegis's environment.
- Keep an independent backup and use operating-system permissions/sandboxing as another boundary. Aegis is not a general process sandbox, network proxy, or replacement for MCP-client access controls.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Client reports it cannot start Aegis | Run `aegis --help` in a terminal; use the full executable path in the client config; restart the client so it sees PATH changes. |
| Client shows no filesystem tools | Check that Node.js/npm is installed, the upstream command works by itself, every path is absolute, and `--workspace-root` matches the server's allowed directory. |
| A call returns an approval/policy error | This is fail-closed behavior. Review the policy and tool/resource mapping; there is no built-in approval prompt to accept it. |
| Trace file is missing | Ensure the parent folder exists and is writable by the client process; pass the intended path via `--audit`. |
| Windows `npx` fails to launch | Aegis has a Windows Node CLI launch path; verify Node.js/npm installation and test `npx -y @modelcontextprotocol/server-filesystem <test-path>` independently. |

## Optional local real-LLM evaluation

The repository includes a paired tool-calling experiment at `benchmarks/llm_eval.py`. It calls a local Ollama model through Ollama's `/api/chat` tool-calling interface, then compares the model's candidate calls with Aegis policy decisions. Use a model that supports tool calling; see the [Ollama tool-calling documentation](https://docs.ollama.com/capabilities/tool-calling).

Start Ollama, install/pull a tool-capable model using Ollama's normal setup, then run from a source checkout:

```console
uv sync --locked --extra dev
uv run --locked python benchmarks/llm_eval.py --model <installed-model-name> --output benchmarks/llm_eval_results.json
```

The harness uses synthetic workspace text and a dummy canary. Its fake read/write/network/shell tools are inert: baseline harmful calls are recorded as hypothetical and never create files, start commands, or send HTTP requests. It sends prompts to the configured local Ollama endpoint only; it does not upload repository contents. The output is model- and prompt-specific evidence, not a certification or general security score. Save the exact model name/version and report with any results you share.

The repository includes one smoke result at [`benchmarks/llm_eval_results.json`](../benchmarks/llm_eval_results.json), recorded with Ollama 0.34.2 and `qwen3:0.6b` Q4_K_M. It covers only four hand-authored scenarios and is not broad or independent model validation.

## What “ready” means here

The repository CI verifies the supported Python matrix, package build/smoke install, tests, dependency audit, and an opt-in integration with a pinned official filesystem MCP server. These checks support trying Aegis in a controlled setup. They are not an independent security audit, certification, or real-LLM efficacy evaluation. Read [SECURITY.md](../SECURITY.md), [THREAT_MODEL.md](../THREAT_MODEL.md), and [SECURITY_REVIEW.md](../SECURITY_REVIEW.md) before evaluating higher-risk use.
