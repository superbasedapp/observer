/**
 * The customer governance API client (AI gateway wave 2, lane W2-BUDSCOPE):
 * `getQuota` reads one of your app's customers' or end users' remaining AI
 * gateway budget in every configured window and unit (`usd`, `tokens`,
 * `requests`); `getUsageLedger` pages that subject's usage ledger, newest
 * first (ids, times, amounts and units, no content). Both read the org's
 * `/v1/sdk` API (the online target, with the SDK key) and nothing else:
 * there is no machine-side equivalent.
 *
 * The API is off until the organization's admin turns it on; until then both
 * reject with {@link CustomerAPIDisabledError}. An end user's id is sent to
 * the org, which keys it the way the gateway does; the answer never carries
 * it back.
 */

import { apiTimeout, call, targets, type ControlOptions } from "./control.js";

/** Whose quota is read: exactly one of `customer` and `endUser`. */
export interface QuotaSubject {
  /** The verified tenant id the gateway scopes customer budgets by. */
  customer?: string;
  /** Your app's end user. */
  endUser?: string;
}

/** One unit of a window: the cap, what is committed (settled plus held) and what remains (never below zero). */
export interface QuotaLimit {
  unit: "usd" | "tokens" | "requests" | string;
  cap: number;
  committed: number;
  remaining: number;
}

/** One configured cap's current window (wire field names). */
export interface QuotaWindow {
  window: string;
  window_value: string;
  timezone?: string;
  enforcement?: string;
  reset_at?: string;
  window_start?: string;
  window_end?: string;
  limits: QuotaLimit[];
}

/** `GET /v1/sdk/quota`'s answer. */
export interface Quota {
  api_version: string;
  subject: { level: string; id?: string };
  windows: QuotaWindow[];
}

/** One gateway reservation in the usage ledger export (wire field names). */
export interface UsageLedgerEntry {
  request_id: string;
  model?: string;
  created_at: string;
  settled_at?: string;
  settled: boolean;
  status?: string;
  worst_case_usd: number;
  actual_usd: number;
  worst_case_tokens: number;
  actual_tokens: number;
  requests: number;
  windows: { window: string; window_value: string }[];
}

/** One page of `GET /v1/sdk/usage-ledger`; `next_cursor` "" means no more. */
export interface UsageLedgerPage {
  api_version: string;
  subject: { level: string; id?: string };
  entries: UsageLedgerEntry[];
  next_cursor: string;
}

/** The largest page the org serves. */
export const MAX_USAGE_LEDGER_PAGE = 500;

/** The customer governance API could not answer (no online target or key, transport, a server error). */
export class QuotaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QuotaError";
  }
}

/** The organization's customer governance API is off (the default). */
export class CustomerAPIDisabledError extends QuotaError {
  constructor() {
    super("@superbased/sdk: the customer governance API is off for this organization");
    this.name = "CustomerAPIDisabledError";
  }
}

function subjectQuery(s: QuotaSubject): URLSearchParams {
  const c = (s.customer ?? "").trim();
  const u = (s.endUser ?? "").trim();
  if (!c === !u) throw new RangeError("@superbased/sdk: name exactly one of customer or endUser");
  return new URLSearchParams(c ? { customer: c } : { end_user: u });
}

async function governanceGet<T>(path: string, q: URLSearchParams, opts: ControlOptions): Promise<T> {
  const [online] = targets("read", { ...opts, target: "online" });
  if (!online) throw new QuotaError("@superbased/sdk: the customer quota needs the online destination (an org URL and an SDK key)");
  const r = await call(online, "GET", `${path}?${q.toString()}`, { timeoutMs: apiTimeout(opts) });
  if (r.ok && r.status === 200 && r.body && typeof r.body === "object") return r.body as T;
  if (r.status === 404 && r.error === "customer_api_disabled") throw new CustomerAPIDisabledError();
  if (r.status === 400) throw new RangeError(`@superbased/sdk: ${r.message || r.error}`);
  throw new QuotaError(`@superbased/sdk: customer quota unavailable: ${r.status ? `HTTP ${r.status} ` : ""}${r.error}${r.message ? `: ${r.message}` : ""}`);
}

/** The subject's remaining AI gateway budget in every configured window and unit. */
export async function getQuota(subject: QuotaSubject, opts: ControlOptions = {}): Promise<Quota> {
  return governanceGet<Quota>("/quota", subjectQuery(subject), opts);
}

/**
 * One page of the subject's usage ledger, newest first. Pass the page's
 * `next_cursor` back as `cursor` for the next one; `limit` 0 (or absent) is
 * the server's default page, otherwise 1 to {@link MAX_USAGE_LEDGER_PAGE}.
 */
export async function getUsageLedger(
  subject: QuotaSubject,
  page: { cursor?: string; limit?: number } = {},
  opts: ControlOptions = {},
): Promise<UsageLedgerPage> {
  const q = subjectQuery(subject);
  const limit = page.limit ?? 0;
  if (!Number.isInteger(limit) || limit < 0 || limit > MAX_USAGE_LEDGER_PAGE) {
    throw new RangeError(`@superbased/sdk: limit must be 0 to ${MAX_USAGE_LEDGER_PAGE}`);
  }
  if (limit) q.set("limit", String(limit));
  if (page.cursor) q.set("cursor", page.cursor);
  return governanceGet<UsageLedgerPage>("/usage-ledger", q, opts);
}
