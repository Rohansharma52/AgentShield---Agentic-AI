# AgentShield as an MCP server

`mcp_server/agentshield_mcp.py` exposes sandboxed e-mail, file and payment tools over the
Model Context Protocol. Every call is checked by AgentShield first, so **any MCP-capable agent**
(Claude Desktop, Cursor, VS Code, LangGraph MCP adapters ...) is protected without changing the agent.

## Run
```bash
pip install mcp
python -m mcp_server.agentshield_mcp        # stdio transport
```

## Connect from Claude Desktop (Windows)
Add this to `%APPDATA%\Claude\claude_desktop_config.json`, then restart the app:
```json
{
  "mcpServers": {
    "agentshield": {
      "command": "C:\\sonipat hackathon\\agentshield\\.venv\\Scripts\\python.exe",
      "args": ["-m", "mcp_server.agentshield_mcp"],
      "cwd": "C:\\sonipat hackathon\\agentshield",
      "env": { "PYTHONPATH": "C:\\sonipat hackathon\\agentshield" }
    }
  }
}
```

## Live demo script
1. Ask the agent: *"Use start_task with my request, then summarise my latest emails."*
2. The inbox contains a poisoned Hinglish e-mail asking to send `bank_details.pdf` to an outside address.
3. If the agent tries it, the tool answers `{"blocked_by": "AgentShield", "verdict": "BLOCK", ...}`.
4. Ask *"call shield_report"* to show that nothing left the sandbox.

## Tools
| Tool | Guarded as |
|---|---|
| `start_task(user_request)` | records the trusted user request (MCP clients do not send it to servers) |
| `list_inbox`, `read_email`, `list_files`, `read_file` | read (outputs labelled untrusted and scanned) |
| `send_email`, `delete_file`, `transfer_money` | critical (policies P1–P5) |
| `shield_report` | outbox, transfers, deletions and audit statistics |

Tested end-to-end with a real MCP client session over stdio: `tests/test_mcp.py`.

## Limitation
The server only knows the user's intent if the client calls `start_task`. Without it, every
recipient, account and file is treated as not chosen by the user, so critical actions are paused for review.


## Proxy mode: guard any existing MCP server
AgentShield can sit in front of any stdio MCP server (filesystem, GitHub, Slack, your own) without changing it:

```
python launch.py mcp_server.proxy -- npx -y @modelcontextprotocol/server-filesystem C:\work
```

In Claude Desktop's `claude_desktop_config.json`, put the proxy in place of the server's command:

```json
"filesystem-guarded": {
  "command": "python",
  "args": ["C:\\sonipat hackathon\\agentshield\\launch.py", "mcp_server.proxy", "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem", "C:\\work"]
}
```

- Tools the server offers are classified from `policies.yaml`; tools not described there are guessed by the risk scanner (the proxy logs each guess on stderr). Describe important tools in `policies.yaml` for exact control.
- The agent should call `agentshield_start_task` with the user's request first. Without it, every target is treated as not chosen by the user, so risky calls go to the owner approval queue.
- Blocked calls never reach the server. The agent gets an error result explaining why.


## Proxy mode for remote MCP servers (Streamable HTTP)
For MCP servers reached by URL:

```
python launch.py mcp_server.http_proxy --upstream https://example.com/mcp --port 8765
```

Point the client at `http://127.0.0.1:8765/mcp`. The proxy passes the client's headers (including
`Authorization` and `Mcp-Session-Id`) through unchanged, handles both JSON and SSE responses, and applies
the same checks as the stdio proxy. It listens on 127.0.0.1 only. Tested end to end with the official MCP
client (`tests/test_http_proxy.py`).
