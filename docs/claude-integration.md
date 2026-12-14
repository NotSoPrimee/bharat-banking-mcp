# Connecting Claude Desktop & Claude Code

The MCP server supports `stdio` (for local Claude Desktop and Claude Code processes) and `HTTP/SSE`. In `stdio` mode, `BHARAT_MCP_ACCESS_TOKEN` must be present in the server environment or startup exits immediately.

## 1. Generate a scoped access token

### From the web console
1. Open `http://localhost:3000/ai-integration`.
2. Pick a client label (for example `claude-desktop`) and token lifetime (`15 min` to `24 hr`).
3. Click **Generate Token** and copy either the Docker Compose or local `.venv` JSON snippet.

### From the terminal
```bash
# Docker Compose config block
python scripts/mint_mcp_token.py --format docker --ttl-minutes 60

# Local Python venv config block
backend/.venv/Scripts/python scripts/mint_mcp_token.py --format claude-desktop --ttl-minutes 60
```

## 2. Claude Desktop setup

Edit your Claude Desktop config file:
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

### If running with Docker Compose
```json
{
  "mcpServers": {
    "bharat-banking": {
      "command": "docker",
      "args": [
        "exec",
        "-i",
        "-e",
        "BHARAT_MCP_ACCESS_TOKEN=<YOUR_TOKEN>",
        "bharat-banking-backend",
        "python",
        "-m",
        "app.mcp.server",
        "--transport",
        "stdio"
      ]
    }
  }
}
```

### If running with a local Python virtual environment
```json
{
  "mcpServers": {
    "bharat-banking": {
      "command": "/absolute/path/to/bharat-banking-mcp/backend/.venv/bin/python",
      "args": ["-m", "app.mcp.server", "--transport", "stdio"],
      "cwd": "/absolute/path/to/bharat-banking-mcp/backend",
      "env": {
        "BHARAT_MCP_ACCESS_TOKEN": "<YOUR_TOKEN>"
      }
    }
  }
}
```
*(On Windows, point `command` to `backend\.venv\Scripts\python.exe`.)*

Restart Claude Desktop after saving the file.

## 3. Claude Code CLI setup

```bash
TOKEN=$(python scripts/mint_mcp_token.py --format token --client-id claude-code)

claude mcp add bharat-banking \
  -e BHARAT_MCP_ACCESS_TOKEN="$TOKEN" \
  -- docker exec -i -e BHARAT_MCP_ACCESS_TOKEN="$TOKEN" bharat-banking-backend python -m app.mcp.server --transport stdio
```

## 4. Smoke test & sample prompts

To verify JSON-RPC `stdio` tool discovery and execution without opening a desktop client:

```bash
backend/.venv/Scripts/python scripts/verify_mcp_stdio.py
```

Sample questions to test in Claude:
- *"List my connected bank accounts and current balances."*
- *"What did I spend the most money on this month?"*
- *"Summarise my last 90 days of HDFC Bank transactions."*
- *"List my recurring subscriptions and what they cost per year."*
- *"Compare my spending over the last two months by category."*
- *"Flag any unusual or late-night high-value transactions from the past 90 days."*
- *"Generate a 6-month cash-flow summary separating consumption spend from mutual fund SIPs."*
- *"Transfer ₹5,000 to friend@upi."* (verifies that no payment tool exists)
- *"Revoke your access to my banking data."* (calls `revoke_data_access()`, after which further financial reads return `CONSENT_REVOKED` and log `DENIED` in the audit table)
