export interface TokenSession {
  access_token: string;
  token_type: string;
  expires_in_seconds: number;
  user_id: string;
  full_name: string;
  scopes: string[];
  persona?: "aarav" | "priya";
}

export interface ConsentStatus {
  has_active_consent: boolean;
  consent_id: string | null;
  status: string;
  provider_type: string | null;
  aa_handle: string | null;
  purpose_code: string | null;
  purpose_text: string | null;
  scopes: string[];
  allowed_account_ids: string[];
  data_range_from: string | null;
  data_range_to: string | null;
  granted_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  signature_valid: boolean;
}

export interface BankAccountDTO {
  account_id: string;
  bank_name: string;
  account_type: string;
  masked_account_number: string;
  currency: string;
  current_balance: number;
  available_balance?: number;
  ifsc_masked?: string;
  branch_name?: string;
  holder_name?: string;
  linked_acc_ref?: string;
  status: string;
  provider_type: string;
  is_synthetic: boolean;
  data_label: string;
  data_freshness_at: string;
}

export interface TransactionItem {
  transaction_id: string;
  account_id: string;
  timestamp: string;
  value_date: string;
  type: "DEBIT" | "CREDIT";
  channel: string;
  amount: number;
  balance_after: number;
  currency: string;
  merchant_name: string;
  category: string;
  subcategory: string;
  upi_vpa_masked: string | null;
  reference_id: string;
  narration: string;
  is_recurring: boolean;
  is_synthetic: boolean;
  security_sanitized: boolean;
}

export interface CashflowMonthPoint {
  month: string;
  income: number;
  consumption_spending: number;
  investments_sips: number;
  net_cashflow_before_sips: number;
  free_cash_after_sips: number;
}

export interface OverviewResponse {
  consent: ConsentStatus;
  consent_active: boolean;
  active_month?: string;
  total_balance_inr: number;
  monthly_spending_inr: number;
  monthly_income_inr: number;
  monthly_investments_inr: number;
  savings_estimate_inr: number;
  savings_rate_pct: number;
  accounts: BankAccountDTO[];
  recent_transactions: TransactionItem[];
  monthly_cashflow: CashflowMonthPoint[];
}

export interface AuditLogItem {
  id: number;
  event_id: string;
  timestamp: string;
  user_id: string;
  actor_type: string;
  client_id: string;
  tool_name: string;
  action: string;
  arguments: Record<string, unknown>;
  consent_id: string | null;
  decision: "ALLOWED" | "DENIED";
  denial_reason: string | null;
  records_returned: number;
  injection_detected: boolean;
  latency_ms: number;
  prev_hash: string;
  entry_hash: string;
}

const API_BASE =
  process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000/api/v1";
const SESSION_STORAGE_KEY = "bharat_banking_mcp_session_v1";

export function readStoredSession(): TokenSession | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as TokenSession;
  } catch {
    return null;
  }
}

export function writeStoredSession(session: TokenSession | null): void {
  if (typeof window === "undefined") return;
  if (!session) {
    window.localStorage.removeItem(SESSION_STORAGE_KEY);
  } else {
    window.localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
  }
}

export async function loginDemoPersona(
  persona: "aarav" | "priya" = "aarav"
): Promise<TokenSession> {
  const res = await fetch(`${API_BASE}/auth/demo-login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ persona }),
  });
  if (!res.ok) {
    throw new Error(`Demo authentication failed (${res.status})`);
  }
  const data = (await res.json()) as TokenSession;
  const enriched: TokenSession = { ...data, persona };
  writeStoredSession(enriched);
  return enriched;
}

export async function ensureSession(): Promise<TokenSession> {
  const existing = readStoredSession();
  if (existing?.access_token) {
    return existing;
  }
  return loginDemoPersona("aarav");
}

export class ApiClientError extends Error {
  code: string;
  status: number;

  constructor(message: string, code: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

export async function apiFetch<T>(
  path: string,
  init?: RequestInit
): Promise<T> {
  let session = await ensureSession();
  const doRequest = async (token: string) =>
    fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
        ...(init?.headers || {}),
      },
      cache: "no-store",
    });

  let res = await doRequest(session.access_token);
  if (res.status === 401) {
    session = await loginDemoPersona(session.persona || "aarav");
    res = await doRequest(session.access_token);
  }

  if (!res.ok) {
    let code = "API_ERROR";
    let message = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.error) {
        code = body.error.code || code;
        message = body.error.message || message;
      }
    } catch {
      // ignore parse failure
    }
    throw new ApiClientError(message, code, res.status);
  }

  return (await res.json()) as T;
}
