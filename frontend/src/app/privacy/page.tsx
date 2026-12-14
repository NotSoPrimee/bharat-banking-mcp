"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  FileKey2,
  Link2,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import {
  apiFetch,
  type AuditLogItem,
  type ConsentStatus,
} from "@/lib/api";
import { formatDateTime } from "@/lib/utils";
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

interface OwnedAccountItem {
  account_id: string;
  bank_name: string;
  account_type: string;
  masked_account_number: string;
  provider_type: string;
  is_synthetic: boolean;
}

interface ProviderInfo {
  id: string;
  name: string;
  status: string;
  description: string;
}

interface ConsentsPayload {
  active_consent: ConsentStatus;
  consent_history: ConsentStatus[];
  owned_accounts: OwnedAccountItem[];
  available_providers: ProviderInfo[];
}

interface AuditPayload {
  chain_integrity: {
    valid: boolean;
    total_records_verified: number;
    error: string | null;
    algorithm: string;
  };
  logs: AuditLogItem[];
}

const ALL_SCOPES = [
  "accounts:read",
  "balances:read",
  "transactions:read",
  "analytics:read",
  "consent:read",
  "consent:revoke",
] as const;

export default function PrivacyAndSecurityPage() {
  const [consents, setConsents] = useState<ConsentsPayload | null>(null);
  const [audit, setAudit] = useState<AuditPayload | null>(null);
  const [decisionFilter, setDecisionFilter] = useState<string>("");

  const [selectedAccounts, setSelectedAccounts] = useState<string[]>([]);
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    ...ALL_SCOPES,
  ]);
  const [providerType, setProviderType] = useState<"SYNTHETIC" | "AA_SANDBOX">(
    "SYNTHETIC"
  );
  const [durationDays, setDurationDays] = useState("30");

  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const qs = decisionFilter ? `?decision=${decisionFilter}` : "";
      const [cRes, aRes] = await Promise.all([
        apiFetch<ConsentsPayload>("/security/consents"),
        apiFetch<AuditPayload>(`/security/audit-logs${qs}`),
      ]);
      setConsents(cRes);
      setAudit(aRes);
      if (cRes.active_consent.allowed_account_ids.length > 0) {
        setSelectedAccounts(cRes.active_consent.allowed_account_ids);
      } else {
        setSelectedAccounts(cRes.owned_accounts.map((a) => a.account_id));
      }
      if (
        cRes.active_consent.provider_type === "AA_SANDBOX" ||
        cRes.active_consent.provider_type === "SYNTHETIC"
      ) {
        setProviderType(cRes.active_consent.provider_type);
      }
    } finally {
      setLoading(false);
    }
  }, [decisionFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleRevoke = async () => {
    setBusy(true);
    try {
      await apiFetch("/security/consents/revoke", {
        method: "POST",
        body: JSON.stringify({
          reason: "Revoked manually from Privacy & Security Dashboard",
        }),
      });
      await loadAll();
    } finally {
      setBusy(false);
    }
  };

  const handleGrantConsent = async () => {
    if (selectedAccounts.length === 0 || selectedScopes.length === 0) return;
    setBusy(true);
    try {
      await apiFetch("/security/consents", {
        method: "POST",
        body: JSON.stringify({
          allowed_account_ids: selectedAccounts,
          scopes: selectedScopes,
          duration_days: Number(durationDays),
          historical_days: 365,
          provider_type: providerType,
        }),
      });
      await loadAll();
    } finally {
      setBusy(false);
    }
  };

  const toggleAccount = (id: string) => {
    setSelectedAccounts((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleScope = (sc: string) => {
    setSelectedScopes((prev) =>
      prev.includes(sc) ? prev.filter((x) => x !== sc) : [...prev, sc]
    );
  };

  if (loading && !consents) {
    return (
      <div className="py-16 text-center text-xs text-slate-500">
        Verifying consent signatures and audit hash chain...
      </div>
    );
  }

  const active = consents?.active_consent;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-950">
            Privacy, Consent Governance &amp; Audit Trail
          </h1>
          <p className="text-xs text-slate-500 mt-0.5">
            RBI Account Aggregator-inspired consent artefacts with cryptographic
            HMAC signatures and append-only SHA-256 audit logs.
          </p>
        </div>
        {audit?.chain_integrity.valid ? (
          <Badge variant="success" className="gap-1">
            <CheckCircle2 className="h-3 w-3" />
            Audit Chain Verified ({audit.chain_integrity.total_records_verified}{" "}
            events)
          </Badge>
        ) : (
          <Badge variant="danger">Audit Chain Alert</Badge>
        )}
      </div>

      {/* Active Consent Card + Emergency Revoke */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="flex flex-row items-start justify-between">
            <div className="flex items-center gap-2">
              {active?.has_active_consent ? (
                <ShieldCheck className="h-4 w-4 text-emerald-700" />
              ) : (
                <ShieldOff className="h-4 w-4 text-red-700" />
              )}
              <div>
                <CardTitle>Current Consent Artefact</CardTitle>
                <CardDescription className="font-mono">
                  {active?.consent_id || "No consent issued"}
                </CardDescription>
              </div>
            </div>
            <Badge
              variant={
                active?.has_active_consent
                  ? "success"
                  : active?.status === "REVOKED"
                  ? "danger"
                  : "warning"
              }
            >
              {active?.status || "NONE"}
            </Badge>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-3 rounded border border-slate-200 bg-slate-50/60 p-3">
              <div>
                <div className="text-slate-400">AA Handle / Subject</div>
                <div className="font-mono text-slate-900">
                  {active?.aa_handle || "—"}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Provider Adapter</div>
                <div className="font-semibold text-slate-900">
                  {active?.provider_type || "—"}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Expires At</div>
                <div className="font-medium text-slate-900">
                  {formatDateTime(active?.expires_at)}
                </div>
              </div>
              <div>
                <div className="text-slate-400">HMAC Signature</div>
                <div className="font-medium text-emerald-700">
                  {active?.signature_valid ? "Verified Valid" : "None / Invalid"}
                </div>
              </div>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 mb-1.5">
                Authorized Read-Only Scopes
              </div>
              <div className="flex flex-wrap gap-1.5">
                {active?.scopes.map((s) => (
                  <Badge key={s} variant="neutral" className="font-mono">
                    {s}
                  </Badge>
                ))}
              </div>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-500 mb-1.5">
                Authorized Bank Accounts
              </div>
              <div className="flex flex-wrap gap-1.5">
                {active?.allowed_account_ids.map((accId) => (
                  <Badge key={accId} variant="outline" className="font-mono">
                    {accId}
                  </Badge>
                ))}
              </div>
            </div>

            {active?.has_active_consent ? (
              <div className="pt-2 border-t border-slate-100 flex items-center justify-between gap-3">
                <span className="text-[11px] text-slate-500">
                  Revoking access immediately blocks Claude and all MCP tools.
                </span>
                <Button
                  variant="danger"
                  onClick={handleRevoke}
                  disabled={busy}
                >
                  Revoke Data Access
                </Button>
              </div>
            ) : (
              <div className="rounded border border-amber-200 bg-amber-50 p-2.5 text-[11px] text-amber-900 flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                <span>
                  AI financial access is currently blocked (
                  {active?.revocation_reason || active?.status}). Issue a new
                  scoped consent artefact on the right to restore read-only
                  access.
                </span>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Issue / Narrow Scoped Consent Builder */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <FileKey2 className="h-4 w-4 text-slate-800" />
              <CardTitle>Issue / Update Scoped Read-Only Consent</CardTitle>
            </div>
            <CardDescription>
              Select exact accounts, scopes, validity window, and backing data
              provider
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-xs">
            <div>
              <div className="text-[11px] font-medium text-slate-600 mb-1.5">
                1. Consented Accounts (Least-Privilege Account Isolation)
              </div>
              <div className="space-y-1.5">
                {consents?.owned_accounts.map((acc) => (
                  <label
                    key={acc.account_id}
                    className="flex items-center justify-between rounded border border-slate-200 px-3 py-2 cursor-pointer hover:bg-slate-50"
                  >
                    <div className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={selectedAccounts.includes(acc.account_id)}
                        onChange={() => toggleAccount(acc.account_id)}
                        className="rounded border-slate-300"
                      />
                      <span className="font-medium text-slate-900">
                        {acc.bank_name}
                      </span>
                      <span className="font-mono text-slate-500">
                        {acc.masked_account_number}
                      </span>
                    </div>
                    <Badge variant="neutral">{acc.account_type}</Badge>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <div className="text-[11px] font-medium text-slate-600 mb-1.5">
                2. Permitted Read-Only Scopes
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                {ALL_SCOPES.map((sc) => (
                  <label
                    key={sc}
                    className="flex items-center gap-1.5 rounded border border-slate-200 px-2.5 py-1.5 cursor-pointer hover:bg-slate-50 font-mono text-[11px]"
                  >
                    <input
                      type="checkbox"
                      checked={selectedScopes.includes(sc)}
                      onChange={() => toggleScope(sc)}
                    />
                    <span>{sc}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-medium text-slate-600 mb-1">
                  3. Data Provider Adapter
                </label>
                <Select
                  value={providerType}
                  onChange={(e) =>
                    setProviderType(
                      e.target.value as "SYNTHETIC" | "AA_SANDBOX"
                    )
                  }
                  className="w-full"
                >
                  <option value="SYNTHETIC">
                    Synthetic Indian Banking Provider
                  </option>
                  <option value="AA_SANDBOX">
                    ReBIT Account Aggregator Sandbox (v2.0.0)
                  </option>
                </Select>
              </div>
              <div>
                <label className="block text-[11px] font-medium text-slate-600 mb-1">
                  4. Consent Expiry Window
                </label>
                <Select
                  value={durationDays}
                  onChange={(e) => setDurationDays(e.target.value)}
                  className="w-full"
                >
                  <option value="1">24 Hours</option>
                  <option value="7">7 Days</option>
                  <option value="30">30 Days</option>
                  <option value="90">90 Days</option>
                </Select>
              </div>
            </div>

            <Button
              variant="primary"
              onClick={handleGrantConsent}
              disabled={
                busy ||
                selectedAccounts.length === 0 ||
                selectedScopes.length === 0
              }
              className="w-full"
            >
              Sign &amp; Activate Scoped Read-Only Consent
            </Button>
          </CardContent>
        </Card>
      </div>

      {/* Connected Providers */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Link2 className="h-4 w-4 text-slate-700" />
            <CardTitle>Connected Banking Data Adapters</CardTitle>
          </div>
          <CardDescription>
            Zero screen-scraping; zero password, OTP, or UPI PIN collection
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {consents?.available_providers.map((p) => (
              <div
                key={p.id}
                className="rounded-md border border-slate-200 p-3.5 flex flex-col justify-between gap-2"
              >
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-900">
                    {p.name}
                  </span>
                  <Badge variant="success">{p.status}</Badge>
                </div>
                <p className="text-xs text-slate-500">{p.description}</p>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {/* Immutable Hash-Chained Audit Log */}
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3">
          <div>
            <CardTitle>
              Immutable Access Audit Log (SHA-256 Hash Chain)
            </CardTitle>
            <CardDescription>
              Every allowed and denied MCP tool invocation is cryptographically
              linked to its predecessor
            </CardDescription>
          </div>
          <Select
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value)}
          >
            <option value="">All Decisions</option>
            <option value="ALLOWED">ALLOWED Only</option>
            <option value="DENIED">DENIED Only</option>
          </Select>
        </CardHeader>
        <CardContent>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] uppercase tracking-wider text-slate-500">
                  <th className="py-2.5 pr-3">Time</th>
                  <th className="py-2.5 pr-3">Client / Actor</th>
                  <th className="py-2.5 pr-3">Tool / Action</th>
                  <th className="py-2.5 pr-3">Decision</th>
                  <th className="py-2.5 pr-3">Records</th>
                  <th className="py-2.5 pr-3">Latency</th>
                  <th className="py-2.5">SHA-256 Entry Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-xs">
                {audit?.logs.map((log) => (
                  <tr key={log.event_id} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3 whitespace-nowrap text-slate-600 tabular-nums">
                      {formatDateTime(log.timestamp)}
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="font-medium text-slate-900">
                        {log.client_id}
                      </div>
                      <div className="text-[10px] text-slate-400">
                        {log.actor_type}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="font-mono font-medium text-slate-900">
                        {log.tool_name}
                      </div>
                      {log.denial_reason ? (
                        <div className="text-[11px] text-red-700">
                          {log.denial_reason}
                        </div>
                      ) : null}
                      {log.injection_detected ? (
                        <Badge variant="warning" className="mt-0.5">
                          Prompt Injection Neutralized
                        </Badge>
                      ) : null}
                    </td>
                    <td className="py-2.5 pr-3">
                      <Badge
                        variant={
                          log.decision === "ALLOWED" ? "success" : "danger"
                        }
                      >
                        {log.decision}
                      </Badge>
                    </td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-700">
                      {log.records_returned}
                    </td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-500">
                      {log.latency_ms}ms
                    </td>
                    <td
                      className="py-2.5 font-mono text-[11px] text-slate-500"
                      title={`prev: ${log.prev_hash}\nentry: ${log.entry_hash}`}
                    >
                      {log.entry_hash.slice(0, 16)}…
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
