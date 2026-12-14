"use client";

import React, { useEffect, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { AlertTriangle, CalendarClock, ShieldAlert, TrendingUp } from "lucide-react";
import { ApiClientError, apiFetch, type CashflowMonthPoint } from "@/lib/api";
import { formatDateShort, formatINR } from "@/lib/utils";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Select,
} from "@/components/ui/primitives";

const CashflowBarChart = dynamic(
  () =>
    import("@/components/charts/financial-charts").then(
      (mod) => mod.CashflowBarChart
    ),
  { ssr: false }
);

const CategoryHorizontalChart = dynamic(
  () =>
    import("@/components/charts/financial-charts").then(
      (mod) => mod.CategoryHorizontalChart
    ),
  { ssr: false }
);

interface AnalyticsBundle {
  available_months: string[];
  monthly_spending: {
    month: string;
    consumption_spending: number;
    investments_and_sips: number;
    total_income: number;
    net_savings: number;
    savings_rate_pct: number;
    highest_spending_category: string | null;
    categories: Array<{
      category: string;
      amount: number;
      transaction_count: number;
      share_pct: number;
    }>;
  };
  recurring_payments: {
    monthly_subscription_total: number;
    annualized_subscription_projection: number;
    monthly_fixed_commitments_total: number;
    subscriptions: Array<{
      merchant_name: string;
      subcategory: string;
      cadence: string;
      average_amount: number;
      next_expected_date: string;
      occurrences: number;
    }>;
    fixed_commitments: Array<{
      merchant_name: string;
      category: string;
      cadence: string;
      average_amount: number;
      next_expected_date: string;
    }>;
  };
  unusual_transactions: {
    flagged_count: number;
    unusual_transactions: Array<{
      transaction_id: string;
      date: string;
      merchant_name: string;
      category: string;
      amount: number;
      severity: "HIGH" | "MEDIUM";
      reasons: string[];
    }>;
  };
  cashflow_report: {
    total_income: number;
    total_consumption_spending: number;
    total_investments_sips: number;
    net_savings: number;
    savings_rate_pct: number;
    monthly_cashflow: CashflowMonthPoint[];
  };
  month_comparison: {
    month_a: string;
    month_b: string;
    spending_delta_amount: number;
    spending_delta_pct: number;
    category_comparisons: Array<{
      category: string;
      month_a_amount: number;
      month_b_amount: number;
      delta_amount: number;
      delta_pct: number;
      trend: "UP" | "DOWN" | "STABLE";
    }>;
  };
}

export default function AnalyticsPage() {
  const [selectedMonth, setSelectedMonth] = useState<string>("");
  const [data, setData] = useState<AnalyticsBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    (async () => {
      try {
        const qs = selectedMonth ? `?month=${encodeURIComponent(selectedMonth)}` : "";
        const res = await apiFetch<AnalyticsBundle>(`/analytics${qs}`);
        if (active) {
          setData(res);
          if (!selectedMonth && res.monthly_spending.month) {
            setSelectedMonth(res.monthly_spending.month);
          }
        }
      } catch (err) {
        if (active) {
          if (err instanceof ApiClientError) {
            setError(`${err.code}: ${err.message}`);
          } else {
            setError("Failed to compute financial analytics.");
          }
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [selectedMonth]);

  if (loading && !data) {
    return (
      <div className="py-16 text-center text-xs text-slate-500">
        Running deterministic Decimal financial analytics...
      </div>
    );
  }

  if (error || !data) {
    return (
      <Card className="border-amber-200">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-700" />
            <CardTitle>Analytics Unavailable</CardTitle>
          </div>
          <CardDescription>{error}</CardDescription>
        </CardHeader>
        <CardContent>
          <Link href="/privacy">
            <Button variant="primary">Grant Analytics Scope Consent</Button>
          </Link>
        </CardContent>
      </Card>
    );
  }

  const ms = data.monthly_spending;
  const rec = data.recurring_payments;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-950">
            Financial Analytics &amp; Anomaly Detection
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Deterministic server-side calculations powering MCP analytics tools.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500">Target Month:</span>
          <Select
            value={selectedMonth}
            onChange={(e) => setSelectedMonth(e.target.value)}
          >
            {data.available_months.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </Select>
        </div>
      </div>

      {/* Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Consumption ({ms.month})</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-xl font-semibold tabular-nums">
              {formatINR(ms.consumption_spending)}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Top: {ms.highest_spending_category || "—"}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Recurring Subscriptions</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-xl font-semibold tabular-nums">
              {formatINR(rec.monthly_subscription_total)}/mo
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              {formatINR(rec.annualized_subscription_projection, true)}/yr
              projected
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Fixed Monthly Commitments</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-xl font-semibold tabular-nums">
              {formatINR(rec.monthly_fixed_commitments_total)}/mo
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Rent, maintenance, NACH SIPs &amp; utilities
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-1">
            <CardDescription>Anomalies (Last 90 Days)</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="text-xl font-semibold tabular-nums">
              {data.unusual_transactions.flagged_count} flagged
            </div>
            <div className="text-[11px] text-amber-700 mt-1">
              Z-score ≥ 2.5σ &amp; adversarial remarks
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Annual Cash-Flow + Category Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <CardTitle>12-Month Cash-Flow Analysis</CardTitle>
            <CardDescription>
              Annual savings rate: {data.cashflow_report.savings_rate_pct}% · Net
              savings: {formatINR(data.cashflow_report.net_savings, true)}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <CashflowBarChart data={data.cashflow_report.monthly_cashflow} />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Spending by Category ({ms.month})</CardTitle>
            <CardDescription>
              Includes consumption and NACH wealth allocations
            </CardDescription>
          </CardHeader>
          <CardContent>
            <CategoryHorizontalChart data={ms.categories} />
          </CardContent>
        </Card>
      </div>

      {/* Recurring Subscriptions + Month-over-Month Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <CalendarClock className="h-4 w-4 text-slate-700" />
              <CardTitle>Recurring Subscriptions &amp; Autopay</CardTitle>
            </div>
            <CardDescription>
              Detected via cadence interval regularity and low amount variance
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="divide-y divide-slate-100 text-xs">
              {rec.subscriptions.map((sub) => (
                <div
                  key={sub.merchant_name}
                  className="py-2.5 flex items-center justify-between"
                >
                  <div>
                    <div className="font-medium text-slate-900">
                      {sub.merchant_name}
                    </div>
                    <div className="text-[11px] text-slate-500">
                      {sub.subcategory} · {sub.cadence} ({sub.occurrences} charges)
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="font-semibold tabular-nums text-slate-950">
                      {formatINR(sub.average_amount)}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Next: {formatDateShort(sub.next_expected_date)}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <TrendingUp className="h-4 w-4 text-slate-700" />
              <CardTitle>
                Month-over-Month Comparison ({data.month_comparison.month_a} vs{" "}
                {data.month_comparison.month_b})
              </CardTitle>
            </div>
            <CardDescription>
              Overall consumption change:{" "}
              {formatINR(data.month_comparison.spending_delta_amount)} (
              {data.month_comparison.spending_delta_pct}%)
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="divide-y divide-slate-100 text-xs">
              {data.month_comparison.category_comparisons
                .slice(0, 7)
                .map((row) => (
                  <div
                    key={row.category}
                    className="py-2.5 flex items-center justify-between"
                  >
                    <div>
                      <div className="font-medium text-slate-900">
                        {row.category}
                      </div>
                      <div className="text-[11px] text-slate-500 tabular-nums">
                        {formatINR(row.month_a_amount, true)} →{" "}
                        {formatINR(row.month_b_amount, true)}
                      </div>
                    </div>
                    <div className="text-right tabular-nums">
                      <Badge
                        variant={
                          row.trend === "UP"
                            ? "warning"
                            : row.trend === "DOWN"
                            ? "success"
                            : "neutral"
                        }
                      >
                        {row.delta_amount > 0 ? "+" : ""}
                        {formatINR(row.delta_amount, true)} ({row.delta_pct}%)
                      </Badge>
                    </div>
                  </div>
                ))}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Unusual & Adversarial Detections */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-700" />
            <CardTitle>Unusual Transactions &amp; Security Alerts</CardTitle>
          </div>
          <CardDescription>
            Statistical Z-score outliers, odd-hour high-value debits, and
            counterparty prompt-injection attempts
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="space-y-2.5">
            {data.unusual_transactions.unusual_transactions.map((u) => (
              <div
                key={u.transaction_id}
                className="rounded-md border border-slate-200 p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Badge
                      variant={u.severity === "HIGH" ? "danger" : "warning"}
                    >
                      {u.severity}
                    </Badge>
                    <span className="font-semibold text-slate-900">
                      {u.merchant_name}
                    </span>
                    <span className="text-slate-400">·</span>
                    <span className="text-slate-500">
                      {formatDateShort(u.date)}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-600">
                    {u.reasons.join(" · ")}
                  </div>
                </div>
                <div className="font-semibold tabular-nums text-sm text-slate-950">
                  {formatINR(u.amount)}
                </div>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
