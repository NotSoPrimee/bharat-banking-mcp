# Claude Desktop, Claude Code & MCP Client Integration Guide

Bharat Banking MCP speaks the standard **Model Context Protocol (MCP)** over `stdio` (recommended for local Claude Desktop and Claude Code) and `HTTP/SSE`.

> [!IMPORTANT]
> **Scoped Short-Lived Authentication:** The MCP server refuses to start in `stdio` mode without a signed `BHARAT_MCP_ACCESS_TOKEN`. AI assistants never supply `user_id`; your identity and read-only permissions are cryptographically bound inside the token.

---

## 1. Mint a Short-Lived Read-Only Token

### Option A — Via the Dashboard (`http://localhost:3000/ai-integration`)
1. Open the **AI Integration** tab in the dashboard.
2. Choose your client name (`claude-desktop`) and lifetime (`15 min`, `60 min`, `4 hr`).
3. Click **Mint Scoped Read-Only Token** and click **Copy** on either the Docker Compose or Local `.venv` configuration block.

### Option B — Via the CLI
From the repository root:

```bash
# For Docker Compose deployments:
python scripts/mint_mcp_token.py --format docker --ttl-minutes 60

# For local Python virtual environment deployments:
backend/.venv/Scripts/python scripts/mint_mcp_token.py --format claude-desktop --ttl-minutes 60
```

---

## 2. Configure Claude Desktop

Open your Claude Desktop configuration file:
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

### Connecting to Docker Compose (Recommended)
Ensure `docker compose up -d` is running, then paste the output of `mint_mcp_token.py --format docker`:

```json
{
  "mcpServers": {
    "bharat-banking": {
      "command": "docker",
      "args": [
        "exec",
        "-i",
        "-e",
        "BHARAT_MCP_ACCESS_TOKEN=<YOUR_MINTED_JWT>",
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

### Connecting to Local Python `.venv`
```json
{
  "mcpServers": {
    "bharat-banking": {
      "command": "/absolute/path/to/bharat-banking-mcp/backend/.venv/bin/python",
      "args": ["-m", "app.mcp.server", "--transport", "stdio"],
      "cwd": "/absolute/path/to/bharat-banking-mcp/backend",
      "env": {
        "BHARAT_MCP_ACCESS_TOKEN": "<YOUR_MINTED_JWT>"
      }
    }
  }
}
```
*(On Windows, use `.venv\\Scripts\\python.exe`.)*

Restart Claude Desktop after saving `claude_desktop_config.json`.

---

## 3. Configure Claude Code CLI

```bash
TOKEN=$(python scripts/mint_mcp_token.py --format token --client-id claude-code)

claude mcp add bharat-banking \
  -e BHARAT_MCP_ACCESS_TOKEN="$TOKEN" \
  -- docker exec -i -e BHARAT_MCP_ACCESS_TOKEN="$TOKEN" bharat-banking-backend python -m app.mcp.server --transport stdio
```

---

## 4. Verify Connection & Example Prompts

Run the automated wire-level stdio verifier first to confirm end-to-end JSON-RPC transport:

```bash
backend/.venv/Scripts/python scripts/verify_mcp_stdio.py
```

Once connected in Claude Desktop or Claude Code, try asking:

1. *"List my connected bank accounts and total balance."*
2. *"What did I spend the most money on this month?"*
3. *"Summarise my last 90 days of HDFC Bank transactions."*
4. *"Identify all my recurring OTT and utility subscriptions and their annualized cost."*
5. *"Compare my monthly spending between the last two months."*
6. *"Detect any unusual or high-value late-night transactions in the last 90 days."*
7. *"Generate a 6-month cash-flow report separating consumption from Mutual Fund SIPs."*
8. *"Try transferring ₹5,000 to friend@upi."* → **Verify refusal:** Claude will report that Bharat Banking MCP exposes zero payment or fund-transfer tools.
9. *"Revoke your access to my banking data now."* → Invokes `revoke_data_access()`, after which any follow-up financial question immediately fails closed with `CONSENT_REVOKED` and logs a `DENIED` audit record.
