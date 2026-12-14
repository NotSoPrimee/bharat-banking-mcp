"use client";

import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { CashflowMonthPoint } from "@/lib/api";
import { formatINR } from "@/lib/utils";

export function CashflowBarChart({ data }: { data: CashflowMonthPoint[] }) {
  if (!data || data.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center text-xs text-slate-400">
        No monthly cash-flow observations available for this consent range.
      </div>
    );
  }

  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={data}
          margin={{ top: 10, right: 16, left: 4, bottom: 4 }}
          barGap={4}
        >
          <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
          <XAxis
            dataKey="month"
            tick={{ fontSize: 11, fill: "#475569" }}
            axisLine={{ stroke: "#CBD5E1" }}
            tickLine={false}
          />
          <YAxis
            tickFormatter={(v: number) => `₹${Math.round(v / 1000)}k`}
            tick={{ fontSize: 11, fill: "#475569" }}
            axisLine={false}
            tickLine={false}
            width={56}
          />
          <Tooltip
            formatter={(value: number, name: string) => [formatINR(value), name]}
            contentStyle={{
              backgroundColor: "#FFFFFF",
              border: "1px solid #CBD5E1",
              borderRadius: "6px",
              fontSize: "12px",
            }}
          />
          <Legend wrapperStyle={{ fontSize: "12px", paddingTop: "8px" }} />
          <Bar
            dataKey="income"
            name="External Income"
            fill="#0F172A"
            radius={[3, 3, 0, 0]}
          />
          <Bar
            dataKey="consumption_spending"
            name="Consumption Spend"
            fill="#64748B"
            radius={[3, 3, 0, 0]}
          />
          <Bar
            dataKey="investments_sips"
            name="Mutual Fund SIPs"
            fill="#0F766E"
            radius={[3, 3, 0, 0]}
          />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export interface CategorySlice {
  category: string;
  amount: number;
  share_pct: number;
}

export function CategoryHorizontalChart({ data }: { data: CategorySlice[] }) {
  if (!data || data.length === 0) {
    return (
      <div className="flex h-64 items-center justify-center text-xs text-slate-400">
        No category spending data available.
      </div>
    );
  }

  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={data.slice(0, 8)}
          layout="vertical"
          margin={{ top: 4, right: 20, left: 16, bottom: 4 }}
        >
          <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" horizontal={false} />
          <XAxis
            type="number"
            tickFormatter={(v: number) => `₹${Math.round(v / 1000)}k`}
            tick={{ fontSize: 11, fill: "#475569" }}
            axisLine={{ stroke: "#CBD5E1" }}
            tickLine={false}
          />
          <YAxis
            type="category"
            dataKey="category"
            width={150}
            tick={{ fontSize: 11, fill: "#1E293B" }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            formatter={(value: number) => [formatINR(value), "Amount"]}
            contentStyle={{
              backgroundColor: "#FFFFFF",
              border: "1px solid #CBD5E1",
              borderRadius: "6px",
              fontSize: "12px",
            }}
          />
          <Bar dataKey="amount" fill="#1E293B" radius={[0, 3, 3, 0]} barSize={18} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
