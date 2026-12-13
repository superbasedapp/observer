// The staff console's fetch client (managed-SaaS M6.8; the routes are
// internal/cloudserver/api/staff.go's staffRoutes). It talks ONLY to the
// staff host's own /staff routes: the staff session is the host-only,
// SameSite=Strict __Host-sbci-staff cookie, which a verified passkey
// assertion mints and JS never reads. Every change also carries the staff
// CSRF header (X-SBCI-Staff-CSRF). The CSRF token arrives only from a
// passkey assertion and is kept in this module's memory alone (never in any
// storage): a reload keeps the session for reading, and the next change asks
// for the passkey again, which the server requires anyway when the last
// assertion is older than 15 minutes.

import {
  credentialToJSON,
  toCreationOptions,
  toRequestOptions,
  type CreationOptionsJSON,
  type CredentialLike,
  type RequestOptionsJSON,
} from "./lib/webauthn";
import type { Capability } from "./lib/model";
import type { AssistantCatalog, Section } from "./lib/envelope";
import { normalizeOrgComponents, normalizePreview, type AvailabilityPreview, type OrgComponents } from "./lib/issue";

import type { AllowlistEntry } from "./lib/allowlist";

export type { AllowlistEntry } from "./lib/allowlist";
export type {
  AvailabilityPreview,
  EnvelopeChange,
  HostDelivery,
  IssueRequest,
  OrgComponentRow,
  OrgComponents,
} from "./lib/issue";

const BASE = "/staff";
const CSRF_HEADER = "X-SBCI-Staff-CSRF";

let csrf: string | null = null;

/** hasStaffCsrf reports whether this page load holds a CSRF token (it was
 *  given by a passkey assertion in this tab). */
export function hasStaffCsrf(): boolean {
  return csrf !== null;
}

/** StaffApiError is a refused or failed staff request: the server's error
 *  code (e.g. reauth_required, csrf_failed, forbidden_role) and message. */
export class StaffApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "StaffApiError";
    this.status = status;
    this.code = code;
  }
}

/** needsPasskey reports whether an error is cured by verifying the passkey
 *  again (a stale assertion, or no CSRF token in this tab). */
export function needsPasskey(err: unknown): boolean {
  return err instanceof StaffApiError && (err.code === "reauth_required" || err.code === "csrf_failed");
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers[CSRF_HEADER] = csrf;
  const res = await fetch(BASE + path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204) return undefined as T;
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    // writeErr's body: {"error": message, "code": code}.
    const e = (data ?? {}) as { error?: string; code?: string };
    throw new StaffApiError(res.status, e.code ?? `http_${res.status}`, e.error ?? `Request failed (${res.status})`);
  }
  return data as T;
}

// ---- session ---------------------------------------------------------------

export interface StaffMe {
  staff_id: string;
  display_name: string;
  role: "support" | "ops" | "admin";
  asserted_at: string;
  fresh_until: string;
  expires_at: string;
}

export const getMe = () => request<StaffMe>("GET", "/api/me");

export interface StaffFeatures {
  features: Record<string, boolean>;
  capabilities: Capability[];
  fresh_window_seconds: number;
  max_reason_characters: number;
}

export const getFeatures = () => request<StaffFeatures>("GET", "/api/features");

/** signInWithPasskey runs one assertion: options from the server, the
 *  browser's passkey prompt, the credential back. It keeps the new CSRF
 *  token. It is both sign-in and the re-verification before a change. */
export async function signInWithPasskey(creds: CredentialsContainer): Promise<void> {
  const begin = await request<{ publicKey: RequestOptionsJSON }>("POST", "/auth/webauthn/assert/begin");
  const cred = (await creds.get({ publicKey: toRequestOptions(begin.publicKey) })) as unknown as CredentialLike | null;
  if (!cred) throw new Error("No passkey was chosen.");
  const fin = await request<{ csrf_token: string }>("POST", "/auth/webauthn/assert/finish", { credential: credentialToJSON(cred) });
  csrf = fin.csrf_token;
}

/** registerPasskey registers a passkey with a one-time enrolment code from
 *  the operator (`observer-cloud staff enrol`). */
export async function registerPasskey(creds: CredentialsContainer, code: string, label: string): Promise<void> {
  const begin = await request<{ publicKey: CreationOptionsJSON }>("POST", "/auth/webauthn/register/begin", { enrolment_code: code });
  const cred = (await creds.create({ publicKey: toCreationOptions(begin.publicKey) })) as unknown as CredentialLike | null;
  if (!cred) throw new Error("No passkey was created.");
  await request("POST", "/auth/webauthn/register/finish", { credential: credentialToJSON(cred), label });
}

export async function signOut(): Promise<void> {
  try {
    await request("POST", "/auth/logout");
  } finally {
    csrf = null;
  }
}

// ---- reads -------------------------------------------------------------------

export interface StaffOrg {
  org_id: string;
  kind: string;
  slug: string;
  display_name: string;
  status: string;
  tenancy: string;
  host_id?: string;
  platform_rail_enabled: boolean;
  lifecycle_gen: number;
  created_at: string;
  updated_at: string;
  members: number;
  grant?: { action: string; plan_name?: string; plan_version?: number; effective_until?: string | null };
  subscription?: { status: string; plan_name?: string; plan_version?: number; period_end?: string | null };
  usage?: { day: string; seats: number; members: number };
  entitlements?: { version: number; issued_at: string };
}

export interface SignedDoc {
  version: number;
  key_id: string;
  issued_at: string;
  issued_by: string;
  body?: unknown;
  body_bytes: number;
}

export interface StaffOrgDetail {
  org: StaffOrg;
  grants: {
    seq: number;
    action: string;
    plan_name?: string;
    plan_version?: number;
    effective_until?: string | null;
    actor: string;
    reason: string;
    at: string;
  }[];
  usage: { day: string; seats: number; members: number; sessions?: number; machine_identities?: number }[];
  entitlements?: SignedDoc;
  intents: {
    verb: string;
    state: string;
    attempts: number;
    last_error_class?: string;
    next_attempt_at: string;
    created_at: string;
    done_at?: string | null;
  }[];
  deletion?: { state: string; blocked_reason?: string; created_at: string; updated_at: string; done_at?: string | null };
}

export const listOrgs = () => request<{ orgs: StaffOrg[] }>("GET", "/api/orgs");
export const getOrg = (id: string) => request<StaffOrgDetail>("GET", `/api/orgs/${encodeURIComponent(id)}`);

export interface AvailabilityInput {
  section: Section;
  key: string;
  value: unknown;
  reason: string;
  author: string;
  updated_at: string;
}

export const listAvailability = () => request<{ inputs: AvailabilityInput[] }>("GET", "/api/availability");
export const getAvailabilityDocument = () => request<{ document: SignedDoc | null }>("GET", "/api/availability/document");

export interface StaffAction {
  action_id: string;
  at: string;
  actor: string;
  verb: string;
  subject_staff_id?: string;
  org_id?: string;
  target?: string;
  detail?: unknown;
  reason: string;
  result: string;
}

export interface LogFilter {
  limit?: number;
  org?: string;
  verb?: string;
  actor?: string;
  before?: string;
}

export function listLog(f: LogFilter = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) {
    if (v !== undefined && v !== "") q.set(k, String(v));
  }
  const qs = q.toString();
  return request<{ actions: StaffAction[] }>("GET", `/api/log${qs ? `?${qs}` : ""}`);
}

/** getOptional reads a route a coordinating lane adds (behind a feature flag
 *  from GET /staff/api/features); the console renders its JSON generically. */
export const getOptional = (path: string) => request<unknown>("GET", path);

/** getAssistantCatalog reads the setup assistant's choices (GET
 *  /staff/api/assistant, action availability.read, feature assistant_hosts):
 *  the provider presets, the harness menu and the price list, each marked by
 *  every pooled host's newest report, and the staged choice's problems. */
export const getAssistantCatalog = () => request<AssistantCatalog>("GET", "/api/assistant");

// ---- writes (each one: a fresh passkey assertion, CSRF, a reason, and a
// staff_actions row written by the server in the same transaction) --------

export const setAvailability = (section: Section, key: string, value: unknown, reason: string) =>
  request<unknown>("PUT", `/api/availability/${section}/${encodeURIComponent(key)}`, { value, reason });

export const deleteAvailability = (section: Section, key: string, reason: string) =>
  request<void>("DELETE", `/api/availability/${section}/${encodeURIComponent(key)}`, { reason });

// ---- issuing the envelope, and per-org components ----------------------------

/** getAvailabilityPreview reads what the next envelope would be if issued
 *  now, against the newest issued one, with the pending request, the last
 *  request's outcome and each host's delivery (action availability.read). */
export const getAvailabilityPreview = () =>
  request<Partial<AvailabilityPreview>>("GET", "/api/availability/preview").then(normalizePreview);

/** IssueBody names the preview the staff member reviewed: the server refuses
 *  (409 inputs_changed) when the inputs or the issued version moved since. */
export interface IssueBody {
  reason: string;
  inputs_digest: string;
  base_version: number;
}

/** issueAvailability queues one issue request (202; action
 *  availability.issue, ops and admin, fresh). A worker signs, stores and
 *  delivers it; poll the preview while it is pending. */
export const issueAvailability = (body: IssueBody) =>
  request<{ request_id: string; state: string }>("POST", "/api/availability/issue", body);

/** cancelAvailabilityIssue cancels the pending issue request (action
 *  availability.issue, ops and admin, fresh; a reason). It becomes failed with
 *  error class "cancelled"; 409 not_pending when the worker finished it first.
 *  The way out when no worker picks requests up, which would otherwise refuse
 *  every later issue. */
export const cancelAvailabilityIssue = (requestId: string, reason: string) =>
  request<{ request_id: string; state: string; error_class: string }>(
    "POST",
    `/api/availability/issue/${encodeURIComponent(requestId)}/cancel`,
    { reason },
  );

/** getOrgComponents reads the per-org components the console switches for
 *  one org: offered in the issued envelope, in the next one, and what the
 *  one button would write (action orgs.read). */
export const getOrgComponents = (orgId: string) =>
  request<Partial<OrgComponents>>("GET", `/api/orgs/${encodeURIComponent(orgId)}/components`).then(normalizeOrgComponents);

/** OrgComponentChange is the components input a switch wrote. */
export interface OrgComponentChange {
  section: Section;
  key: string;
  value: unknown;
  previous: unknown;
}

/** setOrgComponent turns one component on or off for one org. It changes
 *  the INPUT only (action availability.write, ops and admin, fresh): the
 *  org's host changes once an envelope is issued. */
export const setOrgComponent = (orgId: string, component: string, on: boolean, reason: string) =>
  request<OrgComponentChange>(
    "PUT",
    `/api/orgs/${encodeURIComponent(orgId)}/components/${encodeURIComponent(component)}`,
    { on, reason },
  );

// ---- the team create allow-list (team_allowlist.read; writes
// team_allowlist.write, ops and admin, fresh) -----------------------------------

/** listTeamAllowlist reads the allow-list: active entries first, then the
 *  removed ones when includeRemoved, newest first within each. */
export const listTeamAllowlist = (includeRemoved: boolean) =>
  request<{ entries: AllowlistEntry[] | null }>("GET", `/api/team-allowlist${includeRemoved ? "?include_removed=1" : ""}`).then((r) => ({
    entries: r.entries ?? [],
  }));

/** addTeamAllowlistEntry adds one entry (201; 409 exists, 400 invalid_input). */
export const addTeamAllowlistEntry = (kind: string, value: string, reason: string) =>
  request<AllowlistEntry>("POST", "/api/team-allowlist", { kind, value, reason });

/** removeTeamAllowlistEntry removes one active entry (200; 404 not_found). The
 *  row is kept, stamped removed. */
export const removeTeamAllowlistEntry = (entryId: string, reason: string) =>
  request<AllowlistEntry>("DELETE", `/api/team-allowlist/${encodeURIComponent(entryId)}`, { reason });

// ---- deletions (the web twins of `observer-cloud deletions dry-run` and
// `deletions resume`; GET /api/deletions is the queue) ------------------------

/** StaffDeletion is one row of the deletion queue (GET /api/deletions,
 *  action deletions.read): ids, steps, times and enum reasons only. */
export interface StaffDeletion {
  kind: "org" | "account";
  request_id: string;
  org_id?: string;
  state: string;
  step: string;
  origin?: string;
  blocked_reason?: string;
  attempts: number;
  last_error_class?: string;
  created_at: string;
  updated_at: string;
  next_attempt_at: string;
  purge_after?: string;
  done_at?: string;
}

export const listDeletions = () =>
  request<{ deletions: StaffDeletion[] | null }>("GET", "/api/deletions").then((r) => ({ deletions: r.deletions ?? [] }));

/** DeletionDryRun is what the deletion driver would do with one org now
 *  (action deletions.read; it writes nothing). It says whether the org has a
 *  subscription, never its Paddle id. */
export interface DeletionDryRun {
  org_id: string;
  kind: string;
  status: string;
  lifecycle_gen: number;
  host_id: string;
  subscription: { present: boolean; status: string; live: boolean };
  will_cancel_subscription: boolean;
  cooling_off_seconds: number;
  request: {
    request_id: string;
    state: string;
    step: string;
    origin: string;
    purge_after?: string;
    purge_gen: number;
    attempts: number;
    step_entered_at?: string;
  } | null;
  steps: string[];
}

export const getDeletionDryRun = (orgId: string) =>
  request<DeletionDryRun>("GET", `/api/orgs/${encodeURIComponent(orgId)}/deletion/dry-run`);

/** ResumedDeletion is what a resume cleared. */
export interface ResumedDeletion {
  kind: "org" | "account";
  request_id: string;
  org_id?: string;
  step: string;
  state: string;
}

/** resumeDeletion clears a blocked deletion once its reason is fixed
 *  (action deletions.resume, ops and admin, fresh; a reason; 404 when the
 *  request is not blocked). skipDeactivationWait moves an account follow-up
 *  blocked at await_deactivate on. */
export const resumeDeletion = (requestId: string, reason: string, skipDeactivationWait: boolean) =>
  request<ResumedDeletion>("POST", `/api/deletions/${encodeURIComponent(requestId)}/resume`, {
    reason,
    skip_deactivation_wait: skipDeactivationWait,
  });

// ---- staff passkeys (the web twin of `observer-cloud staff credentials`;
// action staff.read, admin) ---------------------------------------------------

export interface StaffCredential {
  credential_id: string;
  label: string;
  transports: string[];
  active: boolean;
  created_at: string;
  last_used_at?: string;
  revoked_at?: string;
}

export const listStaffCredentials = (staffId: string) =>
  request<{ staff_id: string; credentials: StaffCredential[] | null; active: number }>(
    "GET",
    `/api/staff/${encodeURIComponent(staffId)}/credentials`,
  ).then((r) => ({ ...r, credentials: r.credentials ?? [] }));

/** setCsrfForTest seeds the token (render tests only). */
export function setCsrfForTest(t: string | null): void {
  csrf = t;
}

/** PlanGrantBody is the staff plan grant write a later ruling may add
 *  (feature plan_grant_write, POST /staff/api/orgs/{id}/plan-grant). Plan
 *  grants are operator-only CLI by W15-D13 today; the route does not exist,
 *  and the console only calls this when the feature probe says it does. */
export interface PlanGrantBody {
  action: "grant" | "revoke";
  plan?: string;
  version?: number;
  until?: string;
  reason: string;
}

export const postPlanGrant = (orgId: string, body: PlanGrantBody) =>
  request<unknown>("POST", `/api/orgs/${encodeURIComponent(orgId)}/plan-grant`, body);

// ---- CLI sign-in approval (staff device login, L3) --------------------------
// `observer-cloud staff login` shows a code; the signed-in staff member opens
// /staff/device, checks the code and where it was asked from, and approves it
// with a NEW passkey assertion (the server binds that assertion to the code).
// The CLI then holds a staff session of the approver's: their role, their
// name in the log, the 15-minute write window from this assertion.

export interface DeviceGrantView {
  user_code: string;
  client: string;
  requested_from: string;
  requested_at: string;
  expires_at: string;
  same_network: boolean;
  staff_id: string;
  display_name: string;
  role: string;
  status?: "approved" | "denied";
}

export const getDevicePending = (code: string) => request<DeviceGrantView>("GET", `/api/device/pending?user_code=${encodeURIComponent(code)}`);

/** approveDevice runs the approval ceremony: options bound to the code, the
 *  browser's passkey prompt, the assertion back. confirmCode is the code the
 *  staff member typed from their own terminal; the server needs it when the
 *  sign-in was asked from another network. */
export async function approveDevice(creds: CredentialsContainer, code: string, confirmCode = ""): Promise<DeviceGrantView> {
  const begin = await request<{ publicKey: RequestOptionsJSON }>("POST", "/api/device/approve/begin", {
    user_code: code,
    ...(confirmCode ? { confirm_code: confirmCode } : {}),
  });
  const cred = (await creds.get({ publicKey: toRequestOptions(begin.publicKey) })) as unknown as CredentialLike | null;
  if (!cred) throw new Error("No passkey was chosen.");
  return request<DeviceGrantView>("POST", "/api/device/approve/finish", { user_code: code, credential: credentialToJSON(cred) });
}

export const denyDevice = (code: string) => request<DeviceGrantView>("POST", "/api/device/deny", { user_code: code });

// ---- Telemetry screen (private fork; GET /staff/api/telemetry/*, action
// telemetry.read, feature "telemetry": mounted only while the cloud's
// usage-telemetry lane is on). Content-free summaries of the anonymous
// usage lane: no device key, token or link code ever reaches this screen.

export interface TelemetryFilter {
  from?: string;
  to?: string;
  install?: string;
}

export interface TelemetryInstall {
  install_id: string;
  tier: string;
  status: string;
  created_at: string;
  last_seen_at: string;
  revoked_at: string | null;
  client_version: string;
  os: string;
  arch: string;
  events: number;
  batches: number;
  dropped_latest: number;
  dropped_in_range: number;
  retries_in_range: number;
  link_group: string;
}

export interface TelemetryCount {
  key: string;
  count: number;
}

export interface TelemetryOverview {
  filter: { from: string; to: string; install?: string };
  totals: {
    installs: number;
    active: number;
    silent: number;
    revoked: number;
    events: number;
    batches: number;
    quarantined: number;
    dropped_in_range: number;
    retries_in_range: number;
    link_groups: number;
    linked_installs: number;
  };
  installs: TelemetryInstall[] | null;
  daily: { day: string; events: number; batches: number }[] | null;
  event_mix: TelemetryCount[] | null;
  quarantine: TelemetryCount[] | null;
}

export interface TelemetryModels {
  models: { model: string; provider: string; cycles: number; p50_ms: number; p95_ms: number; avg_input_size: number; avg_output_size: number; avg_cache_pct: number }[] | null;
  tokens: { model_tier: string; role: string; events: number; tokens_in: number; tokens_out: number; cache_read: number }[] | null;
  tools: { tool: string; calls: number; events: number }[] | null;
  adapters: { adapter: string; launch: string; sessions: number }[] | null;
}

export interface TelemetryErrors {
  total: number;
  rows: { error_class: string; surface: string; count: number; first_seen: string; last_seen: string }[] | null;
}

export interface TelemetryInstallPage {
  install: TelemetryInstall;
  link_group: { group: string; created_at: string; code_set_at: string; members: { install_id: string; joined_at: string; last_seen_at: string }[] } | null;
  batches: { batch_uuid: string; received_at: string; contract_version: string; client_version: string; os: string; arch: string; event_count: number }[] | null;
  batches_page: { page: number; per_page: number; total: number };
  events: { seq: number; event: string; event_ts: string; received_at: string; fields: unknown }[] | null;
  events_page: { page: number; per_page: number; total: number };
}

function telemetryQuery(f: TelemetryFilter & Record<string, string | number | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) {
    if (v !== undefined && v !== "") q.set(k, String(v));
  }
  const qs = q.toString();
  return qs ? `?${qs}` : "";
}

export const getTelemetryOverview = (f: TelemetryFilter) => request<TelemetryOverview>("GET", `/api/telemetry/overview${telemetryQuery({ ...f })}`);
export const getTelemetryModels = (f: TelemetryFilter) => request<TelemetryModels>("GET", `/api/telemetry/models${telemetryQuery({ ...f })}`);
export const getTelemetryErrors = (f: TelemetryFilter) => request<TelemetryErrors>("GET", `/api/telemetry/errors${telemetryQuery({ ...f })}`);
export const getTelemetryInstall = (f: TelemetryFilter & { event_page?: number; batch_page?: number; event?: string }) =>
  request<TelemetryInstallPage>("GET", `/api/telemetry/install${telemetryQuery({ ...f })}`);
