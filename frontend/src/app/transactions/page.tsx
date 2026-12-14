"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Search, ShieldAlert, X } from "lucide-react";
import {
  ApiClientError,
  apiFetch,
  type BankAccountDTO,
  type TransactionItem,
} from "@/lib/api";
import { formatDateShort, formatDateTime, formatINR } from "@/lib/utils";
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

interface TransactionsPayload {
  total_matched: number;
  returned_count: number;
  start_date: string;
  end_date: string;
  available_categories: string[];
  transactions: TransactionItem[];
}

export default function TransactionsPage() {
  const [accounts, setAccounts] = useState<BankAccountDTO[]>([]);
  const [data, setData] = useState<TransactionsPayload | null>(null);
  const [selectedTxn, setSelectedTxn] = useState<TransactionItem | null>(null);

  const [query, setQuery] = useState("");
  const [accountId, setAccountId] = useState("");
  const [dateRange, setDateRange] = useState("90d");
  const [txnType, setTxnType] = useState("");
  const [channel, setChannel] = useState("");
  const [category, setCategory] = useState("");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadTransactions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        date_range: dateRange,
        limit: "150",
      });
      if (query.trim()) params.set("query", query.trim());
      if (accountId) params.set("account_id", accountId);
      if (txnType) params.set("txn_type", txnType);
      if (channel) params.set("channel", channel);
      if (category) params.set("category", category);

      const [accRes, txnRes] = await Promise.all([
        apiFetch<{ accounts: BankAccountDTO[] }>("/accounts"),
        apiFetch<TransactionsPayload>(`/transactions?${params.toString()}`),
      ]);
      setAccounts(accRes.accounts);
      setData(txnRes);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setError(`${err.code}: ${err.message}`);
      } else {
        setError("Unable to fetch transactions.");
      }
    } finally {
      setLoading(false);
    }
  }, [accountId, category, channel, dateRange, query, txnType]);

  useEffect(() => {
    const timer = setTimeout(() => {
      void loadTransactions();
    }, 180);
    return () => clearTimeout(timer);
  }, [loadTransactions]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-950">
          Transaction Ledger
        </h1>
        <p className="text-xs text-slate-500 mt-0.5">
          Parameterized read-only search across UPI, NEFT, IMPS, NACH, and POS
          records with automatic PII redaction and prompt-injection filtering.
        </p>
      </div>

      {/* Search & Multi-Facet Filter Bar */}
      <Card>
        <CardContent className="pt-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
            <div className="relative lg:col-span-2">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-3 top-2.5" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search merchant, narration, UTR, or spam test..."
                className="pl-8"
              />
            </div>

            <Select
              value={accountId}
              onChange={(e) => setAccountId(e.target.value)}
            >
              <option value="">All Consented Accounts</option>
              {accounts.map((a) => (
                <option key={a.account_id} value={a.account_id}>
                  {a.bank_name} ({a.masked_account_number.slice(-4)})
                </option>
              ))}
            </Select>

            <Select
              value={dateRange}
              onChange={(e) => setDateRange(e.target.value)}
            >
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
              <option value="90d">Last 90 Days</option>
              <option value="180d">Last 180 Days</option>
              <option value="365d">Last 365 Days</option>
              <option value="this_month">This Month</option>
              <option value="last_month">Last Month</option>
            </Select>

            <Select
              value={channel}
              onChange={(e) => setChannel(e.target.value)}
            >
              <option value="">All Channels</option>
              <option value="UPI">UPI</option>
              <option value="NEFT">NEFT</option>
              <option value="IMPS">IMPS</option>
              <option value="NACH">NACH Mandate</option>
              <option value="POS">Card POS</option>
              <option value="INTEREST">Interest</option>
            </Select>

            <Select
              value={txnType}
              onChange={(e) => setTxnType(e.target.value)}
            >
              <option value="">Debits &amp; Credits</option>
              <option value="DEBIT">Debits Only</option>
              <option value="CREDIT">Credits Only</option>
            </Select>
          </div>

          {data?.available_categories && data.available_categories.length > 0 ? (
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <button
                onClick={() => setCategory("")}
                className={`rounded px-2 py-0.5 text-[11px] font-medium border ${
                  category === ""
                    ? "bg-slate-900 text-white border-slate-900"
                    : "bg-slate-50 text-slate-600 border-slate-200 hover:bg-slate-100"
                }`}
              >
                All Categories
              </button>
              {data.available_categories.map((cat) => (
                <button
                  key={cat}
                  onClick={() => setCategory(cat === category ? "" : cat)}
                  className={`rounded px-2 py-0.5 text-[11px] font-medium border ${
                    category === cat
                      ? "bg-slate-900 text-white border-slate-900"
                      : "bg-slate-50 text-slate-600 border-slate-200 hover:bg-slate-100"
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>
          ) : null}
        </CardContent>
      </Card>

      {error ? (
        <Card className="border-amber-200">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-amber-700" />
              <CardTitle>Consent Gate Blocked Query</CardTitle>
            </div>
            <CardDescription>{error}</CardDescription>
          </CardHeader>
          <CardContent>
            <Link href="/privacy">
              <Button variant="primary">Review Consent Settings</Button>
            </Link>
          </CardContent>
        </Card>
      ) : null}

      {/* Selected Transaction Inspector Panel */}
      {selectedTxn ? (
        <Card className="border-slate-900 bg-slate-50/50">
          <CardHeader className="flex flex-row items-start justify-between pb-2">
            <div>
              <div className="flex items-center gap-2">
                <CardTitle>{selectedTxn.merchant_name}</CardTitle>
                <Badge variant="outline">{selectedTxn.channel}</Badge>
                {selectedTxn.security_sanitized ? (
                  <Badge variant="warning">
                    Prompt-Injection / PII Sanitized
                  </Badge>
                ) : null}
              </div>
              <CardDescription className="font-mono mt-0.5">
                ID: {selectedTxn.transaction_id} · UTR/Ref:{" "}
                {selectedTxn.reference_id}
              </CardDescription>
            </div>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setSelectedTxn(null)}
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 text-xs">
              <div>
                <div className="text-slate-400">Timestamp</div>
                <div className="font-medium text-slate-900">
                  {formatDateTime(selectedTxn.timestamp)}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Amount</div>
                <div className="font-semibold tabular-nums text-slate-950">
                  {selectedTxn.type === "CREDIT" ? "+" : "-"}
                  {formatINR(selectedTxn.amount)}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Balance After</div>
                <div className="font-medium tabular-nums text-slate-900">
                  {formatINR(selectedTxn.balance_after)}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Masked UPI VPA</div>
                <div className="font-mono text-slate-800">
                  {selectedTxn.upi_vpa_masked || "—"}
                </div>
              </div>
            </div>
            <div className="mt-3 rounded border border-slate-200 bg-white p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">
                Sanitized Narration (Sent to LLM as Untrusted Data)
              </div>
              <div className="font-mono text-xs text-slate-800 mt-0.5 break-all">
                {selectedTxn.narration}
              </div>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {/* Ledger Table */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between pb-2">
          <div>
            <CardTitle>
              Transactions{" "}
              {data
                ? `(${data.returned_count} shown of ${data.total_matched} matched)`
                : ""}
            </CardTitle>
            <CardDescription>
              Click any row to inspect UTR reference, masked VPA, and
              sanitization metadata
            </CardDescription>
          </div>
          {data ? (
            <span className="text-[11px] font-mono text-slate-500">
              {data.start_date} → {data.end_date}
            </span>
          ) : null}
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="py-12 text-center text-xs text-slate-400">
              Querying consented transactions...
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                    <th className="py-2.5 pr-4">Date</th>
                    <th className="py-2.5 pr-4">Merchant &amp; Narration</th>
                    <th className="py-2.5 pr-4">Category</th>
                    <th className="py-2.5 pr-4">Channel</th>
                    <th className="py-2.5 pr-4 text-right">Amount</th>
                    <th className="py-2.5 text-right">Balance After</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-xs">
                  {data?.transactions.map((txn) => (
                    <tr
                      key={txn.transaction_id}
                      onClick={() => setSelectedTxn(txn)}
                      className="cursor-pointer hover:bg-slate-50"
                    >
                      <td className="py-2.5 pr-4 whitespace-nowrap tabular-nums text-slate-600">
                        {formatDateShort(txn.value_date)}
                      </td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center gap-1.5">
                          <span className="font-medium text-slate-900">
                            {txn.merchant_name}
                          </span>
                          {txn.is_recurring ? (
                            <Badge variant="outline">Recurring</Badge>
                          ) : null}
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
                      <td
                        className={`py-2.5 pr-4 text-right font-semibold tabular-nums whitespace-nowrap ${
                          txn.type === "CREDIT"
                            ? "text-emerald-700"
                            : "text-slate-900"
                        }`}
                      >
                        {txn.type === "CREDIT" ? "+" : "-"}
                        {formatINR(txn.amount)}
                      </td>
                      <td className="py-2.5 text-right tabular-nums text-slate-500 whitespace-nowrap">
                        {formatINR(txn.balance_after)}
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
