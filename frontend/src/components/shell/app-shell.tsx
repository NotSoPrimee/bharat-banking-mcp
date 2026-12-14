"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  ArrowLeftRight,
  BarChart3,
  Cpu,
  Landmark,
  Lock,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import {
  apiFetch,
  ensureSession,
  loginDemoPersona,
  type TokenSession,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/primitives";

const NAV_ITEMS = [
  { href: "/", label: "Overview", icon: Activity },
  { href: "/accounts", label: "Accounts", icon: Landmark },
  { href: "/transactions", label: "Transactions", icon: ArrowLeftRight },
  { href: "/analytics", label: "Analytics", icon: BarChart3 },
  { href: "/ai-integration", label: "AI Integration", icon: Cpu },
  { href: "/privacy", label: "Privacy & Security", icon: ShieldCheck },
] as const;

interface HealthState {
  status: string;
  read_only_enforced: boolean;
  allowlisted_mcp_tools_count: number;
  audit_chain_valid: boolean;
  audit_events_count: number;
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const [session, setSession] = useState<TokenSession | null>(null);
  const [health, setHealth] = useState<HealthState | null>(null);
  const [switching, setSwitching] = useState(false);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const s = await ensureSession();
        if (active) setSession(s);
        const h = await apiFetch<HealthState>("/health");
        if (active) setHealth(h);
      } catch {
        // handled by page error state
      }
    })();
    return () => {
      active = false;
    };
  }, [pathname]);

  const handlePersonaChange = async (persona: "aarav" | "priya") => {
    setSwitching(true);
    try {
      const next = await loginDemoPersona(persona);
      setSession(next);
      window.location.reload();
    } finally {
      setSwitching(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F8FAFC] text-slate-900 flex flex-col lg:flex-row">
      {/* Institutional Left Sidebar */}
      <aside className="w-full lg:w-64 lg:fixed lg:inset-y-0 border-b lg:border-b-0 lg:border-r border-slate-200 bg-white flex flex-col justify-between z-20">
        <div>
          <div className="px-5 py-5 border-b border-slate-200">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="h-7 w-7 rounded bg-slate-900 text-white flex items-center justify-center text-xs font-bold tracking-wider">
                  BB
                </div>
                <div>
                  <div className="text-sm font-semibold tracking-tight text-slate-950">
                    Bharat Banking MCP
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Read-Only AI Infrastructure
                  </div>
                </div>
              </div>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              <Badge variant="default" className="gap-1">
                <Lock className="h-2.5 w-2.5" />0 Write Tools
              </Badge>
              <Badge variant="warning">Synthetic Dataset</Badge>
            </div>
          </div>

          <nav className="p-3 space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive =
                item.href === "/"
                  ? pathname === "/"
                  : pathname.startsWith(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={cn(
                    "flex items-center gap-2.5 rounded-md px-3 py-2 text-xs font-medium transition-colors",
                    isActive
                      ? "bg-slate-900 text-white"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-950"
                  )}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        {/* Bottom Tenant Switcher & Cryptographic Posture */}
        <div className="p-4 border-t border-slate-200 space-y-3 bg-slate-50/60">
          <div>
            <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-500 mb-1.5">
              <UserCheck className="h-3 w-3" />
              <span>Authenticated Tenant</span>
            </div>
            <select
              aria-label="Switch isolated synthetic tenant"
              disabled={switching}
              value={
                session?.user_id === "usr_priya_02" ? "priya" : "aarav"
              }
              onChange={(e) =>
                handlePersonaChange(e.target.value as "aarav" | "priya")
              }
              className="w-full h-8 rounded border border-slate-300 bg-white px-2 text-xs font-medium text-slate-800 focus:border-slate-900 focus:outline-none"
            >
              <option value="aarav">Aarav Sharma (3 Bank Accounts)</option>
              <option value="priya">Priya Nair (Isolated Tenant)</option>
            </select>
          </div>

          <div className="rounded border border-slate-200 bg-white p-2.5 text-[11px] space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-slate-500">MCP Allowlist</span>
              <span className="font-mono font-semibold text-slate-900">
                {health ? `${health.allowlisted_mcp_tools_count} tools` : "15 tools"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500">Audit Hash Chain</span>
              <span
                className={cn(
                  "font-medium",
                  health?.audit_chain_valid !== false
                    ? "text-emerald-700"
                    : "text-red-700"
                )}
              >
                {health?.audit_chain_valid !== false ? "SHA-256 Verified" : "Alert"}
              </span>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-h-screen">
        <header className="border-b border-slate-200 bg-white px-6 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-600">
            <span className="font-semibold text-slate-900">
              Core Principle:
            </span>{" "}
            AI can understand your money, but cannot move your money.
          </div>
          <div className="flex items-center gap-3 text-xs">
            <span className="text-slate-500 hidden sm:inline">
              User ID:{" "}
              <code className="font-mono text-slate-800">
                {session?.user_id || "usr_aarav_01"}
              </code>
            </span>
            <Link
              href="/privacy"
              className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-700" />
              Consent & Audit Controls
            </Link>
          </div>
        </header>

        <main className="flex-1 px-6 py-6 max-w-7xl w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
