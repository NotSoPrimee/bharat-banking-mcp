"use client";

import React, { useEffect, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Landmark,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiFetch, type OverviewResponse } from "@/lib/api";
import { formatDateShort, formatINR } from "@/lib/utils";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/primitives";

const CashflowBarChart = dynamic(
  () =>
    import("@/components/charts/financial-charts").then(
      (mod) => mod.CashflowBarChart
    ),
  {
    ssr: false,
    loading: () => (
      <div className="h-72 flex items-center justify-center text-xs text-slate-400">
        Loading cash-flow chart...
      </div>
    ),
  }
);

export default function OverviewPage() {
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await apiFetch<OverviewResponse>("/overview");
        if (active) setData(res);
      } catch (err) {
        if (active)
          setError(
            err instanceof Error ? err.message : "Failed to load overview."
          );
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="py-16 text-center text-xs text-slate-500">
        Verifying signed consent artefact and loading financial overview...
      </div>
    );
  }

  if (error) {
    return (
      <Card className="border-red-200">
        <CardHeader>
          <CardTitle className="text-red-800">Backend Connection Error</CardTitle>
          <CardDescription>{error}</CardDescription>
        </CardHeader>
      </Card>
    );
  }

  if (!data || !data.consent_active) {
    return (
      <Card className="border-amber-200 bg-white">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-700" />
            <CardTitle>Financial Data Access Revoked or Expired</CardTitle>
          </div>
          <CardDescription>
            Status: <span className="font-mono">{data?.consent.status || "NONE"}</span>.
            Bharat Banking MCP enforces zero-trust consent checks on every read.
            Neither Claude nor this dashboard can read balances or transactions
            without an active signed Consent Artefact.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Link href="/privacy">
            <Button variant="primary">Manage &amp; Grant Read-Only Consent</Button>
          </Link>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-950">
            Financial Overview
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Consolidated read-only snapshot across {data.accounts.length} consented
            Indian deposit accounts ({data.active_month}).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="success" className="gap-1">
            <ShieldCheck className="h-3 w-3" />
            Consent {data.consent.consent_id?.slice(0, 12)} Active
          </Badge>
          <Badge variant="warning">
            {data.consent.provider_type === "AA_SANDBOX"
              ? "ReBIT AA Sandbox"
              : "Synthetic Environment"}
          </Badge>
        </div>
      </div>

      {/* Key Financial KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Total Consented Balance</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-semibold tracking-tight tabular-nums text-slate-950">
              {formatINR(data.total_balance_inr)}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Across {data.accounts.length} active deposit accounts
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>
              Monthly Income ({data.active_month})
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-semibold tracking-tight tabular-nums text-slate-950">
              {formatINR(data.monthly_income_inr)}
            </div>
            <div className="text-[11px] text-emerald-700 mt-1">
              Excludes internal self-transfers
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>
              Consumption Spending ({data.active_month})
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-semibold tracking-tight tabular-nums text-slate-950">
              {formatINR(data.monthly_spending_inr)}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              + {formatINR(data.monthly_investments_inr, true)} Mutual Fund SIPs
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Net Savings Estimate</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-semibold tracking-tight tabular-nums text-slate-950">
              {formatINR(data.savings_estimate_inr)}
            </div>
            <div className="text-[11px] text-slate-600 mt-1">
              Savings rate:{" "}
              <span className="font-semibold text-slate-900">
                {data.savings_rate_pct}%
              </span>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Cash-Flow Chart + Connected Accounts Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>6-Month Cash-Flow Trajectory</CardTitle>
            <CardDescription>
              External income vs. household consumption spending and NACH SIP
              investments
            </CardDescription>
          </CardHeader>
          <CardContent>
            <CashflowBarChart data={data.monthly_cashflow} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between">
            <div>
              <CardTitle>Consented Accounts</CardTitle>
              <CardDescription>Masked identifiers only</CardDescription>
            </div>
            <Link
              href="/accounts"
              className="text-xs font-medium text-slate-700 hover:text-slate-950 underline"
            >
              View all
            </Link>
          </CardHeader>
          <CardContent className="space-y-3">
            {data.accounts.map((acc) => (
              <div
                key={acc.account_id}
                className="flex items-center justify-between rounded-md border border-slate-200 p-3"
              >
                <div className="flex items-center gap-2.5">
                  <div className="h-8 w-8 rounded bg-slate-100 flex items-center justify-center text-slate-700">
                    <Landmark className="h-4 w-4" />
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-900">
                      {acc.bank_name}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500">
                      {acc.masked_account_number} · {acc.account_type}
                    </div>
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-xs font-semibold tabular-nums text-slate-950">
                    {formatINR(acc.current_balance)}
                  </div>
                  <div className="text-[10px] text-slate-400">
                    {acc.is_synthetic ? "SYNTHETIC" : "AA SANDBOX"}
                  </div>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {/* Recent Sanitized Transaction Activity */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div>
            <CardTitle>Recent Transaction Activity</CardTitle>
            <CardDescription>
              All counterparty narrations pass through prompt-injection
              neutralization and PII redaction
            </CardDescription>
          </div>
          <Link
            href="/transactions"
            className="text-xs font-medium text-slate-700 hover:text-slate-950 underline"
          >
            Explore ledger
          </Link>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 pr-4">Date</th>
                  <th className="py-2.5 pr-4">Merchant / Counterparty</th>
                  <th className="py-2.5 pr-4">Category</th>
                  <th className="py-2.5 pr-4">Channel</th>
                  <th className="py-2.5 text-right">Amount (INR)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {data.recent_transactions.map((txn) => (
                  <tr key={txn.transaction_id} className="hover:bg-slate-50/80">
                    <td className="py-2.5 pr-4 whitespace-nowrap text-slate-600 tabular-nums">
                      {formatDateShort(txn.value_date)}
                    </td>
                    <td className="py-2.5 pr-4">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-slate-900">
                          {txn.merchant_name}
                        </span>
                        {txn.security_sanitized ? (
                          <Badge variant="warning">Sanitized</Badge>
                        ) : null}
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 truncate max-w-md">
                        {txn.narration}
                      </div>
                    </td>
                    <td className="py-2.5 pr-4">
                      <Badge variant="neutral">{txn.category}</Badge>
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-600">
                      {txn.channel}
                    </td>
                    <td className="py-2.5 text-right font-semibold tabular-nums whitespace-nowrap">
                      <span
                        className={
                          txn.type === "CREDIT"
                            ? "text-emerald-700 inline-flex items-center gap-0.5"
                            : "text-slate-900 inline-flex items-center gap-0.5"
                        }
                      >
                        {txn.type === "CREDIT" ? (
                          <ArrowDownLeft className="h-3 w-3" />
                        ) : (
                          <ArrowUpRight className="h-3 w-3 text-slate-400" />
                        )}
                        {txn.type === "CREDIT" ? "+" : "-"}
                        {formatINR(txn.amount)}
                      </span>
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
