"use client";

import React, { useEffect, useState } from "react";
import { Check, Copy, Cpu, KeyRound, Lock, Terminal } from "lucide-react";
import { apiFetch, type TokenSession } from "@/lib/api";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
  Select,
} from "@/components/ui/primitives";

interface McpToolMeta {
  name: string;
  group: string;
  scope: string;
  read_only: boolean;
  description: string;
}

interface McpStatusPayload {
  server_name: string;
  protocol_version: string;
  status: string;
  read_only_guarantee: string;
  write_tools_count: number;
  allowlisted_tools_count: number;
  consent_active: boolean;
  consent_id: string | null;
  consent_expires_at: string | null;
  tools: McpToolMeta[];
  backend_path: string;
  claude_desktop_template: Record<string, unknown>;
  docker_claude_desktop_template: Record<string, unknown>;
}

export default function AiIntegrationPage() {
  const [status, setStatus] = useState<McpStatusPayload | null>(null);
  const [clientId, setClientId] = useState("claude-desktop");
  const [ttlMinutes, setTtlMinutes] = useState("60");
  const [mintedToken, setMintedToken] = useState<string | null>(null);
  const [minting, setMinting] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await apiFetch<McpStatusPayload>("/mcp/status");
        if (active) setStatus(res);
      } catch {
        // handled gracefully
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleMintToken = async () => {
    setMinting(true);
    try {
      const res = await apiFetch<TokenSession>("/auth/mcp-token", {
        method: "POST",
        body: JSON.stringify({
          client_id: clientId,
          expires_minutes: Number(ttlMinutes),
        }),
      });
      setMintedToken(res.access_token);
    } finally {
      setMinting(false);
    }
  };

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const tokenPlaceholder =
    mintedToken || "<CLICK_MINT_SCOPED_TOKEN_ABOVE>";

  const localConfigJson = JSON.stringify(
    {
      mcpServers: {
        "bharat-banking": {
          command: `${status?.backend_path || "./backend"}/.venv/Scripts/python.exe`,
          args: ["-m", "app.mcp.server", "--transport", "stdio"],
          cwd: status?.backend_path || "./backend",
          env: {
            BHARAT_MCP_ACCESS_TOKEN: tokenPlaceholder,
          },
        },
      },
    },
    null,
    2
  );

  const dockerConfigJson = JSON.stringify(
    {
      mcpServers: {
        "bharat-banking": {
          command: "docker",
          args: [
            "exec",
            "-i",
            "-e",
            `BHARAT_MCP_ACCESS_TOKEN=${tokenPlaceholder}`,
            "bharat-banking-backend",
            "python",
            "-m",
            "app.mcp.server",
            "--transport",
            "stdio",
          ],
        },
      },
    },
    null,
    2
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-950">
            AI &amp; Model Context Protocol Integration
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Connect Claude Desktop, Claude Code, or MCP-compatible clients via
            short-lived, read-only scoped tokens.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge
            variant={status?.status === "READY" ? "success" : "warning"}
          >
            MCP Status: {status?.status || "LOADING"}
          </Badge>
          <Badge variant="default" className="gap-1">
            <Lock className="h-3 w-3" />0 Write Tools
          </Badge>
        </div>
      </div>

      {/* Architecture Posture Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Protocol &amp; Engine</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-base font-semibold text-slate-950">
              {status?.protocol_version || "FastMCP 4.x"}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Supports stdio (Claude Desktop) &amp; HTTP/SSE
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Allowlisted Read-Only Surface</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-base font-semibold text-slate-950">
              {status?.allowlisted_tools_count ?? 15} Permitted Tools ·{" "}
              {status?.write_tools_count ?? 0} Payment Tools
            </div>
            <div className="text-[11px] text-emerald-700 mt-1">
              Verified at server startup &amp; ORM session flush
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Untrusted Counterparty Defense</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-base font-semibold text-slate-950">
              Active Sanitizer + PII Redactor
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Neutralizes prompt-injection directives in UPI narrations
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Scoped Token Minter */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-slate-800" />
            <CardTitle>Mint Short-Lived MCP Client Access Token</CardTitle>
          </div>
          <CardDescription>
            Generates a cryptographically signed JWT bound to your user ID and
            read-only scopes. AI models can never override user identity via
            tool arguments.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mb-1">
                Client Identifier (Logged in Audit Trail)
              </label>
              <Input
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
                placeholder="claude-desktop"
              />
            </div>
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mb-1">
                Token Lifetime
              </label>
              <Select
                value={ttlMinutes}
                onChange={(e) => setTtlMinutes(e.target.value)}
                className="w-full"
              >
                <option value="15">15 Minutes (High Security)</option>
                <option value="60">60 Minutes (Standard Session)</option>
                <option value="240">4 Hours (Workday Session)</option>
                <option value="1440">24 Hours (Local Development)</option>
              </Select>
            </div>
            <div className="flex items-end">
              <Button
                variant="primary"
                onClick={handleMintToken}
                disabled={minting}
                className="w-full"
              >
                {minting ? "Signing JWT..." : "Mint Scoped Read-Only Token"}
              </Button>
            </div>
          </div>

          {mintedToken ? (
            <div className="rounded-md border border-emerald-200 bg-emerald-50/50 p-3">
              <div className="flex items-center justify-between mb-1">
                <span className="text-[11px] font-semibold text-emerald-900">
                  Signed BHARAT_MCP_ACCESS_TOKEN (auto-inserted into configs
                  below)
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => copyText("token", mintedToken)}
                >
                  {copiedKey === "token" ? (
                    <Check className="h-3 w-3" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedKey === "token" ? "Copied" : "Copy Token"}
                </Button>
              </div>
              <div className="font-mono text-[11px] text-slate-800 break-all">
                {mintedToken}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* Claude Desktop & Docker Configurations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-slate-700" />
              <div>
                <CardTitle>Claude Desktop (Docker Compose)</CardTitle>
                <CardDescription>
                  Paste into claude_desktop_config.json when running Docker
                </CardDescription>
              </div>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => copyText("docker", dockerConfigJson)}
            >
              {copiedKey === "docker" ? (
                <Check className="h-3 w-3" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
              {copiedKey === "docker" ? "Copied" : "Copy"}
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="rounded-md bg-slate-950 text-slate-100 p-3.5 text-[11px] font-mono overflow-x-auto leading-relaxed">
              {dockerConfigJson}
            </pre>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div className="flex items-center gap-2">
              <Cpu className="h-4 w-4 text-slate-700" />
              <div>
                <CardTitle>Claude Desktop (Local Python .venv)</CardTitle>
                <CardDescription>
                  Direct stdio execution against local backend environment
                </CardDescription>
              </div>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => copyText("local", localConfigJson)}
            >
              {copiedKey === "local" ? (
                <Check className="h-3 w-3" />
              ) : (
                <Copy className="h-3 w-3" />
              )}
              {copiedKey === "local" ? "Copied" : "Copy"}
            </Button>
          </CardHeader>
          <CardContent>
            <pre className="rounded-md bg-slate-950 text-slate-100 p-3.5 text-[11px] font-mono overflow-x-auto leading-relaxed">
              {localConfigJson}
            </pre>
          </CardContent>
        </Card>
      </div>

      {/* Allowlisted Tools Reference */}
      <Card>
        <CardHeader>
          <CardTitle>Allowlisted MCP Tool Registry (15 Tools)</CardTitle>
          <CardDescription>
            Every financial tool requires both a matching JWT scope and an
            active, signed user Consent Artefact
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 pr-4">Tool Name</th>
                  <th className="py-2.5 pr-4">Domain</th>
                  <th className="py-2.5 pr-4">Required Scope</th>
                  <th className="py-2.5 pr-4">Posture</th>
                  <th className="py-2.5">Specification</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {status?.tools.map((tool) => (
                  <tr key={tool.name} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-4 font-mono font-semibold text-slate-900">
                      {tool.name}()
                    </td>
                    <td className="py-2.5 pr-4 text-slate-600">{tool.group}</td>
                    <td className="py-2.5 pr-4">
                      <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-800">
                        {tool.scope}
                      </code>
                    </td>
                    <td className="py-2.5 pr-4">
                      {tool.read_only ? (
                        <Badge variant="success">Read-Only</Badge>
                      ) : (
                        <Badge variant="outline">Consent Kill-Switch</Badge>
                      )}
                    </td>
                    <td className="py-2.5 text-slate-600">
                      {tool.description}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
