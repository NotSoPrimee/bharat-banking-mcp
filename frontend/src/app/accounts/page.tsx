"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Clock, FileSpreadsheet, Landmark, Lock, ShieldAlert } from "lucide-react";
import { ApiClientError, apiFetch, type BankAccountDTO } from "@/lib/api";
import { formatDateTime, formatINR } from "@/lib/utils";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/primitives";

interface AccountsPayload {
  consent_id: string;
  provider_type: string;
  total_balance_inr: number;
  accounts: BankAccountDTO[];
}

interface StatementRow {
  month: string;
  period_start: string;
  period_end: string;
  opening_balance: number;
  closing_balance: number;
  total_credits: number;
  total_debits: number;
  transaction_count: number;
}

export default function AccountsPage() {
  const [data, setData] = useState<AccountsPayload | null>(null);
  const [selectedAccount, setSelectedAccount] = useState<string | null>(null);
  const [statements, setStatements] = useState<StatementRow[]>([]);
  const [loadingStmts, setLoadingStmts] = useState(false);
  const [error, setError] = useState<{ code: string; message: string } | null>(
    null
  );
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await apiFetch<AccountsPayload>("/accounts");
        if (active) {
          setData(res);
          if (res.accounts.length > 0) {
            setSelectedAccount(res.accounts[0].account_id);
          }
        }
      } catch (err) {
        if (active) {
          if (err instanceof ApiClientError) {
            setError({ code: err.code, message: err.message });
          } else {
            setError({
              code: "LOAD_FAILED",
              message: "Unable to load consented accounts.",
            });
          }
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedAccount) return;
    let active = true;
    setLoadingStmts(true);
    (async () => {
      try {
        const res = await apiFetch<{
          account: BankAccountDTO;
          statements: StatementRow[];
        }>(`/accounts/${selectedAccount}`);
        if (active) setStatements(res.statements);
      } catch {
        if (active) setStatements([]);
      } finally {
        if (active) setLoadingStmts(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [selectedAccount]);

  if (loading) {
    return (
      <div className="py-16 text-center text-xs text-slate-500">
        Loading consented deposit accounts...
      </div>
    );
  }

  if (error) {
    return (
      <Card className="border-amber-200">
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-amber-700" />
            <CardTitle>Account Access Restricted ({error.code})</CardTitle>
          </div>
          <CardDescription>{error.message}</CardDescription>
        </CardHeader>
        <CardContent>
          <Link href="/privacy">
            <Button variant="primary">Configure Data Consent</Button>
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
            Connected Deposit Accounts
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            Raw account numbers are encrypted at rest with AES/Fernet and never
            transmitted to AI clients.
          </p>
        </div>
        <div className="text-right">
          <div className="text-[11px] uppercase tracking-wider text-slate-500">
            Consolidated Liquidity
          </div>
          <div className="text-xl font-semibold tabular-nums text-slate-950">
            {formatINR(data?.total_balance_inr)}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {data?.accounts.map((acc) => {
          const isSelected = selectedAccount === acc.account_id;
          return (
            <Card
              key={acc.account_id}
              onClick={() => setSelectedAccount(acc.account_id)}
              className={
                isSelected
                  ? "cursor-pointer border-slate-900 ring-1 ring-slate-900"
                  : "cursor-pointer hover:border-slate-300"
              }
            >
              <CardHeader className="pb-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Landmark className="h-4 w-4 text-slate-700" />
                    <CardTitle>{acc.bank_name}</CardTitle>
                  </div>
                  <Badge variant={acc.is_synthetic ? "warning" : "outline"}>
                    {acc.is_synthetic ? "SYNTHETIC" : "AA SANDBOX"}
                  </Badge>
                </div>
                <CardDescription className="font-mono">
                  {acc.masked_account_number} · {acc.account_type}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3">
                <div>
                  <div className="text-[11px] text-slate-500">
                    Current / Available Balance
                  </div>
                  <div className="text-lg font-semibold tabular-nums text-slate-950">
                    {formatINR(acc.current_balance)}
                  </div>
                </div>
                <div className="border-t border-slate-100 pt-2.5 space-y-1 text-[11px] text-slate-600">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Branch</span>
                    <span className="truncate max-w-[170px] text-right">
                      {acc.branch_name || "—"}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">IFSC (Minimized)</span>
                    <span className="font-mono">{acc.ifsc_masked || "—"}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Freshness</span>
                    <span className="inline-flex items-center gap-1">
                      <Clock className="h-3 w-3 text-emerald-700" />
                      {formatDateTime(acc.data_freshness_at)}
                    </span>
                  </div>
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Reconciled Monthly Statements Drawer */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <div className="flex items-center gap-2">
            <FileSpreadsheet className="h-4 w-4 text-slate-700" />
            <div>
              <CardTitle>
                Reconciled Monthly Statements ({selectedAccount})
              </CardTitle>
              <CardDescription>
                Verified invariant: Opening Balance + Credits − Debits = Closing
                Balance
              </CardDescription>
            </div>
          </div>
          <Badge variant="neutral" className="gap-1">
            <Lock className="h-3 w-3" />
            Read-Only Ledger
          </Badge>
        </CardHeader>
        <CardContent>
          {loadingStmts ? (
            <div className="py-8 text-center text-xs text-slate-400">
              Loading monthly statements...
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                    <th className="py-2.5 pr-4">Month</th>
                    <th className="py-2.5 pr-4 text-right">Opening (INR)</th>
                    <th className="py-2.5 pr-4 text-right">Total Credits</th>
                    <th className="py-2.5 pr-4 text-right">Total Debits</th>
                    <th className="py-2.5 pr-4 text-right">Closing (INR)</th>
                    <th className="py-2.5 text-right">Txns</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs tabular-nums">
                  {statements.map((st) => (
                    <tr key={st.month} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-4 font-mono font-medium text-slate-900">
                        {st.month}
                      </td>
                      <td className="py-2.5 pr-4 text-right text-slate-600">
                        {formatINR(st.opening_balance)}
                      </td>
                      <td className="py-2.5 pr-4 text-right text-emerald-700">
                        +{formatINR(st.total_credits)}
                      </td>
                      <td className="py-2.5 pr-4 text-right text-slate-800">
                        -{formatINR(st.total_debits)}
                      </td>
                      <td className="py-2.5 pr-4 text-right font-semibold text-slate-950">
                        {formatINR(st.closing_balance)}
                      </td>
                      <td className="py-2.5 text-right text-slate-500">
                        {st.transaction_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
