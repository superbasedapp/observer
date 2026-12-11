/**
 * The AI Apps governance seam on the SDK side (contract
 * docs/plans/ai-apps-seam-build-contract-2026-12-02.md sections 2.2, 2.3,
 * 2.5 and 2.7): the `admissionRoute` setting, verification of a signed
 * policy pull (pinned key, ETag), the deterministic v1 subset evaluated
 * in-process, the capability tokens that refuse a body this SDK cannot run,
 * and the token-cap lease client. Python, Go and Java hold the same rules;
 * all four run sdk/contract/verdict-cases.json, admission-route-cases.json
 * and policy-verify-cases.json.
 *
 * Every refusal or unavailable message says why, the next step and where.
 */

import { createHash } from "node:crypto";
import { ed25519VerifyGo } from "./ed25519go.js";
import { policyFloorKey, readPolicyFloor, writePolicyFloor, type PolicyFloor } from "./policyfloor.js";

export const ROUTES = ["in-sdk", "org", "edge", "both"] as const;
export type AdmissionRoute = (typeof ROUTES)[number] | "none";
export const ENV_ROUTE = "SUPERBASED_ADMISSION_ROUTE";
export const ENV_PIN = "SUPERBASED_POLICY_KEY_PIN";
export const ENV_ORG_ID = "SUPERBASED_ORG_ID";
/** The app an SDK key given by argument or environment is bound to (the SDK-held file's service and environment_id lines otherwise). */
export const ENV_BOUND_SERVICE = "SUPERBASED_BOUND_SERVICE";
export const ENV_BOUND_ENVIRONMENT_ID = "SUPERBASED_BOUND_ENVIRONMENT_ID";
export const DOCS_ROUTE = "https://superbased.app/docs/sdk#admission-route";
export const DOCS_POLICY = "https://superbased.app/docs/sdk#in-sdk-policy";
export const ATTR_ROUTE = "sbo.admission.route";
export const ATTR_ROUTE_SOURCE = "sbo.admission.route_source";
export const ATTR_POLICY_VERSION = "sbo.admission.policy_version";
export const ROUTE_NOT_CONFIGURED = "route_not_configured";
export const ROUTE_NONE_REASON = "admission is not configured: run superbased-sdk setup or set SUPERBASED_ADMISSION_ROUTE";
export const ROUTE_ORG_MISSING =
  "admission goes to the organization, but the gateway address or SDK key is missing: run superbased-sdk setup, or set SUPERBASED_ORG_URL and SUPERBASED_API_KEY";
export const NO_PIN_WARNING = "superbased: in-SDK checks need the organization's key: run superbased-sdk setup again";
/** P3 (operator, 2026-12-02): a credential file with a pin and no org_id (an
 *  older file) never pulls a policy unbound; D8: why, the command, the link. */
export const NO_ORG_ID_WARNING = "superbased: in-SDK checks need the organization id, and this SDK credential file has none (it predates in-SDK policy); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see " + DOCS_POLICY;

/** Finding L1a: the signed policy is checked against the app the key is
 *  bound to, so with none known the pull is refused, never verified against
 *  the server's unsigned answer alone; D8: why, the command, the link. */
export const NO_SERVICE_WARNING =
  "superbased: in-SDK checks need the app this SDK key is bound to, and none is known (the SDK credential file predates key binding, and SUPERBASED_BOUND_SERVICE is not set); requests are checked by the organization instead. Re-run setup: superbased-sdk setup; see " +
  DOCS_POLICY;

/** The warning for an in-SDK route missing its pin, org id or bound service
 *  ("" when all are set). Any missing, the policy pull refuses (no_pin) and
 *  requests go to the organization: the binding check is never skipped. */
export function seamCredentialWarning(pin: string, orgId: string, service = ""): string {
  if (!pin) return NO_PIN_WARNING;
  if (!orgId) return NO_ORG_ID_WARNING;
  if (!goTrimSpace(service ?? "")) return NO_SERVICE_WARNING;
  return "";
}
export const KEY_CHANGED_WARNING = "superbased: the organization's signing key changed: re-run superbased-sdk setup to trust the new key";
export const LEASE_EXPIRED_REASON = "the app's token budget could not be confirmed with the organization (lease expired)";
export const CAP_EXHAUSTED_REASON =
  "the app's token budget is used up for this period; raise the cap on the organization's Limits page or wait for the next window";

const LEGACY: Record<string, [AdmissionRoute, string[]]> = {
  online: ["org", ["argument", "env", "sdk_file", "inferred"]],
  local: ["edge", ["argument", "env", "sdk_file"]],
  both: ["both", ["argument", "env", "sdk_file"]],
};

/** An admission route value that is not a route: init fails (no fallback). */
export class RouteError extends Error {}

/** The contract 2.7 resolution table: [route, route_source]. */
export function resolveRoute(
  argument: string | null | undefined,
  envValue: string | null | undefined,
  sdkFileValue: string | null | undefined,
  destination: string,
  destinationSource: string,
): [AdmissionRoute, string] {
  const rows: [string | null | undefined, string, string][] = [
    [argument, "argument", "init({ admissionRoute })"],
    [envValue, "env", ENV_ROUTE],
    [sdkFileValue, "sdk_file", "the SDK-held file's admission_route= line"],
  ];
  for (const [raw, src, where] of rows) {
    const v = (raw ?? "").trim().toLowerCase();
    if (!v) continue;
    if (!(ROUTES as readonly string[]).includes(v)) {
      throw new RouteError(
        `${where} is ${JSON.stringify(raw)}, which is not an admission route: set it to one of ${ROUTES.join(", ")} (run superbased-sdk setup to write it for you); see ${DOCS_ROUTE}`,
      );
    }
    return [v as AdmissionRoute, src];
  }
  const legacy = LEGACY[(destination ?? "").trim().toLowerCase()];
  if (legacy && legacy[1].includes(destinationSource)) return [legacy[0], "legacy_destination"];
  return ["none", "default"];
}

export function announceLine(route: string, source: string, policyVersion = 0): string {
  return `superbased: admission route ${route} (${source})` + (policyVersion > 0 ? ` - policy v${policyVersion}` : "");
}

export function staleLine(applied: number, published: number): string {
  return `superbased: admission policy v${applied} applied, the organization published v${published}`;
}

// --- Go-compatible text -------------------------------------------------------------

const GO_SPACE = new Set(
  "\t\n\v\f\r \u0085                 　",
);

/** Go's strings.TrimSpace (unicode.IsSpace), which the org engine trims with. */
export function goTrimSpace(s: string): string {
  let i = 0;
  let j = s.length;
  while (i < j && GO_SPACE.has(s[i])) i++;
  while (j > i && GO_SPACE.has(s[j - 1])) j--;
  return s.slice(i, j);
}

function utf8Len(s: string): number {
  return new TextEncoder().encode(s).length;
}

// --- strict decode and capability tokens (2.5) --------------------------------------

type Json = Record<string, unknown>;
type Kind = "str" | "bool" | "int" | "list" | "obj";
const TOP: Record<string, Kind> = {
  mode: "str", strict: "bool", scope: "str", secret_remote_judge: "str", judge_chunk_bytes: "int",
  judge_chunk_overlap_bytes: "int", prefilter: "obj", criteria: "list", normalize: "bool",
  scan_tool_results: "bool", applies_to: "obj", heuristics: "str", order: "list", chain: "bool", allow: "obj", rate: "obj",
};
const PREFILTER: Record<string, Kind> = { allow: "list", deny: "list", max_message_bytes: "int" };
const CRITERION: Record<string, Kind> = {
  id: "str", type: "str", name: "str", definition: "str", topics: "list", decision: "str", severity: "str",
  fail_mode: "str", timeout_ms: "int", categories: "list", action: "str",
};
const SELECTOR: Record<string, Kind> = { services: "list", keys: "list", models: "list", tags: "list" };
const ALLOW: Record<string, Kind> = { models: "list", providers: "list" };
const RATE: Record<string, Kind> = { per_instance: "obj" };
const PER_INSTANCE: Record<string, Kind> = { requests: "int", window_seconds: "int" };

class UnknownField extends Error {}

function check(obj: unknown, schema: Record<string, Kind>, where: string): Json {
  if (obj === undefined || obj === null) return {};
  if (typeof obj !== "object" || Array.isArray(obj)) throw new UnknownField(`${where} is not an object`);
  for (const [k, v] of Object.entries(obj as Json)) {
    const t = schema[k];
    if (!t) throw new UnknownField(`${where}.${k} is not a known field`);
    if (v === null) continue;
    const ok =
      (t === "str" && typeof v === "string") ||
      (t === "bool" && typeof v === "boolean") ||
      (t === "int" && typeof v === "number" && Number.isInteger(v)) ||
      (t === "list" && Array.isArray(v)) ||
      (t === "obj" && typeof v === "object" && !Array.isArray(v));
    if (!ok) throw new UnknownField(`${where}.${k} has the wrong type`);
  }
  return obj as Json;
}

export function decodeBody(raw: string | Json): Json {
  let body: unknown;
  try {
    body = typeof raw === "string" ? JSON.parse(raw) : raw;
  } catch (e) {
    throw new UnknownField(`the policy body is not JSON (${String(e)})`);
  }
  const b = check(body, TOP, "policy");
  check(b.prefilter, PREFILTER, "prefilter");
  ((b.criteria as unknown[]) ?? []).forEach((c, i) => check(c, CRITERION, `criteria[${i}]`));
  check(b.applies_to, SELECTOR, "applies_to");
  check(b.allow, ALLOW, "allow");
  const rate = check(b.rate, RATE, "rate");
  check(rate.per_instance, PER_INSTANCE, "rate.per_instance");
  return b;
}

export const CAP_V1 = "sdk.admission.v1";
export const CAP_ALLOWLIST_RATE = "admission.allowlist_rate";
export const CAP_JUDGE = "judge";
export const CAP_UNKNOWN = "sdk.admission.unknown";
/** What this SDK runs in-process. */
export const ADVERTISED = [CAP_ALLOWLIST_RATE, CAP_V1];
export const KNOWN_CRITERION_TYPES = ["custom", "denied_topics", "external", "jailbreak", "pii", "secrets", "valid_use_case"];

/** The declarative rows of admission-sdk-capabilities.json: [token, when, fields or types]. */
export const CAP_ROWS: [string, string, string[]][] = [
  [CAP_V1, "always", []],
  [CAP_ALLOWLIST_RATE, "field_set", ["allow", "rate"]],
  [CAP_JUDGE, "criterion_type", ["valid_use_case", "custom"]],
  [CAP_JUDGE, "secret_remote_judge_on", []],
  [CAP_JUDGE, "criterion_field_set", ["fail_mode", "timeout_ms"]],
  ["sdk.admission.denied_topics", "criterion_type", ["denied_topics"]],
  ["sdk.admission.jailbreak", "criterion_type", ["jailbreak"]],
  ["sdk.admission.jailbreak", "field_set", ["heuristics"]],
  ["sdk.admission.pii", "criterion_type", ["pii"]],
  ["sdk.admission.secrets", "criterion_type", ["secrets"]],
  [CAP_UNKNOWN, "detector_fields_on_other_type", []],
  ["sdk.admission.external", "criterion_type", ["external"]],
  ["sdk.admission.prefilter_regex", "prefilter_field_set", ["allow", "deny"]],
  ["sdk.admission.normalize", "field_set", ["normalize"]],
  ["sdk.admission.tool_results", "field_set", ["scan_tool_results"]],
  ["sdk.admission.order", "field_set", ["order", "chain"]],
  [CAP_UNKNOWN, "criterion_type_unknown", []],
];

function isSet(v: unknown): boolean {
  if (v === undefined || v === null || v === false || v === 0 || v === "") return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === "object") return Object.keys(v as Json).length > 0;
  return true;
}

export function requiredCaps(body: Json): string[] {
  const crits = ((body.criteria as Json[]) ?? []).filter((c) => c && typeof c === "object");
  const pre = (body.prefilter as Json) ?? {};
  const ctype = (c: Json) => goTrimSpace(String(c.type ?? ""));
  const out = new Set<string>();
  for (const [token, when, arg] of CAP_ROWS) {
    let hit = false;
    switch (when) {
      case "always":
        hit = true;
        break;
      case "field_set":
        hit = arg.some((k) => isSet(body[k]));
        break;
      case "secret_remote_judge_on": {
        const s = goTrimSpace(String(body.secret_remote_judge ?? "")).toLowerCase();
        hit = s !== "" && s !== "allow";
        break;
      }
      case "prefilter_field_set":
        hit = arg.some((k) => isSet(pre[k]));
        break;
      case "criterion_type":
        hit = crits.some((c) => arg.includes(ctype(c)));
        break;
      case "criterion_field_set":
        hit = crits.some((c) => arg.some((k) => isSet(c[k])));
        break;
      case "criterion_type_unknown":
        hit = crits.some((c) => !KNOWN_CRITERION_TYPES.includes(ctype(c)));
        break;
      case "detector_fields_on_other_type":
        hit = crits.some((c) => !["pii", "secrets"].includes(ctype(c)) && (isSet(c.categories) || isSet(c.action)));
        break;
    }
    if (hit) out.add(token);
  }
  return [...out].sort();
}

export interface PolicyPlan {
  outcome: "local" | "route_to_org" | "refuse_policy";
  rejectCode: string;
  missing: string[];
  body: Json | null;
}

export function planFor(raw: string | Json, advertised: string[] = ADVERTISED): PolicyPlan {
  let body: Json;
  try {
    body = decodeBody(raw);
  } catch {
    return { outcome: "refuse_policy", rejectCode: "unknown_field", missing: [], body: null };
  }
  const adv = new Set([...advertised, CAP_JUDGE]);
  const req = requiredCaps(body);
  const missing = req.filter((t) => !adv.has(t));
  if (missing.length) {
    return { outcome: "refuse_policy", rejectCode: missing.includes(CAP_UNKNOWN) ? "unknown_field" : "capability_mismatch", missing, body };
  }
  if (req.includes(CAP_JUDGE)) return { outcome: "route_to_org", rejectCode: "", missing: [], body };
  return { outcome: "local", rejectCode: "", missing: [], body };
}

export function refusalMessage(code: string, missing: string[]): string {
  const why =
    code === "unknown_field"
      ? "the organization's AI app policy uses a field this SDK version does not know"
      : `the organization's AI app policy uses checks this SDK cannot run in-process (${missing.join(", ")})`;
  return `superbased: ${why}; requests are checked by the organization instead. Upgrade the superbased SDK, or set admission_route=org to make that explicit; see ${DOCS_POLICY}`;
}

// --- local evaluation (2.5) ------------------------------------------------------------

export interface SeamRequest {
  text: string;
  service?: string;
  key_id?: string;
  model?: string;
  models?: string[];
  provider?: string;
  tags?: string[];
}

export interface LocalVerdict {
  outcome: "decided";
  allowed: boolean;
  decision: string;
  severity: string;
  criterion: string;
  reason: string;
  degraded: string;
  mode: string;
  retryAfterMs: number;
}

export function parseMode(s: unknown): string {
  const v = goTrimSpace(String(s ?? "")).toLowerCase();
  if (v === "off" || v === "disabled") return "off";
  if (v === "enforce") return "enforce";
  return "observe";
}

function one(list: unknown, v: string): boolean {
  v = goTrimSpace(v ?? "");
  const l = (list as string[]) ?? [];
  if (!l.length || !v) return true;
  return l.some((x) => {
    const t = goTrimSpace(String(x));
    return t === "*" || t.toLowerCase() === v.toLowerCase();
  });
}

export function selectorApplies(sel: Json | undefined, r: SeamRequest): boolean {
  if (!sel) return true;
  let models = one(sel.models, r.model ?? "");
  for (const m of r.models ?? []) {
    if (models) break;
    if (goTrimSpace(m ?? "")) models = one(sel.models, m);
  }
  if (!one(sel.services, r.service ?? "") || !one(sel.keys, r.key_id ?? "") || !models) return false;
  const ts = (sel.tags as string[]) ?? [];
  const tags = r.tags ?? [];
  if (!ts.length || !tags.length) return true;
  return tags.some((t) => one(ts, t));
}

export function allowMatch(list: string[], v: string): boolean {
  v = goTrimSpace(v ?? "").toLowerCase();
  if (!v) return false;
  return list.some((e) => {
    const x = goTrimSpace(String(e)).toLowerCase();
    return x.endsWith("*") ? v.startsWith(x.slice(0, -1)) : x === v;
  });
}

/** rate.per_instance: a token bucket per running process. */
export class RateBucket {
  private tokens: number | null = null;
  private at = 0;
  private shape = "";
  constructor(private readonly clock: () => number = () => Date.now()) {}
  /** 0 when a token was taken, else retry_after_ms. */
  take(requests: number, windowSeconds: number): number {
    // The node engine's InstanceRateLimiter + RateResult; no requests or no window admits.
    if (!(requests > 0) || !(windowSeconds > 0)) return 0;
    const now = this.clock() / 1000;
    const rate = requests / windowSeconds;
    const shape = `${requests}/${windowSeconds}`;
    if (this.tokens === null || this.shape !== shape) {
      this.tokens = requests;
      this.shape = shape;
    } else {
      this.tokens = Math.min(requests, this.tokens + (now - this.at) * rate);
    }
    this.at = now;
    if (this.tokens >= 1) {
      this.tokens -= 1;
      return 0;
    }
    // The wait truncated to nanoseconds, rounded up to milliseconds, at least 1.
    const waitNs = Math.trunc(((1 - this.tokens) / rate) * 1e9);
    return Math.max(1, Math.ceil(waitNs / 1e6));
  }
}

export function evaluate(body: Json, r: SeamRequest, bucket?: RateBucket): LocalVerdict {
  const mode = parseMode(body.mode);
  const v = (decision: string, severity: string, criterion = "", reason = "", degraded = "", retry = 0): LocalVerdict => ({
    outcome: "decided",
    allowed: mode === "off" || mode !== "enforce" || decision === "allow" || decision === "flag",
    decision, severity, criterion, reason, degraded, mode, retryAfterMs: retry,
  });
  if (mode === "off") return v("allow", "info");
  if (!selectorApplies(body.applies_to as Json | undefined, r)) return v("allow", "info", "", "policy does not apply to this request (applies_to)");
  const allow = (body.allow as Json) ?? {};
  const am = (allow.models as string[]) ?? [];
  if (am.length) {
    // Every model the call may run on must be allowed; naming none is a deny.
    const named = [r.model ?? "", ...(r.models ?? [])].filter((m) => goTrimSpace(m ?? ""));
    // Naming none has its own reason (E2E-13), an end user's text: it names
    // no developer step; the dashboard says to pass the model to admit().
    if (!named.length) return v("deny", "warn", "allow.model", "This request named no model, and this app allows only listed models.");
    if (!named.every((m) => allowMatch(am, m))) return v("deny", "warn", "allow.model", "This model is not allowed for this app.");
  }
  const ap = (allow.providers as string[]) ?? [];
  if (ap.length && !allowMatch(ap, r.provider ?? "")) return v("deny", "warn", "allow.provider", "This provider is not allowed for this app.");
  const text = goTrimSpace(String(r.text ?? ""));
  const limit = Number(((body.prefilter as Json) ?? {}).max_message_bytes ?? 0);
  if (limit > 0 && utf8Len(text) > limit) return v("deny", "warn", "prefilter.length", "Request exceeds the maximum allowed length.", "prefiltered");
  // rate.per_instance last, and only for a request nothing refused (the node engine's order).
  const per = ((body.rate as Json) ?? {}).per_instance as Json | undefined;
  if (per && bucket) {
    const retry = bucket.take(Number(per.requests) || 0, Number(per.window_seconds) || 0);
    if (retry) return v("deny", "warn", "rate.instance", "Too many requests from this app instance; retry shortly.", "", retry);
  }
  return v("allow", "info", "", "", text === "" ? "empty-text" : "");
}

// --- policy verification (2.2) ---------------------------------------------------------

const CAP_GRAMMAR = /^[a-z][a-z0-9_.]{0,63}$/;

function b64url(s: string): Buffer {
  return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

function lp(parts: Buffer[], s: string): void {
  const b = Buffer.from(s, "utf8");
  const len = Buffer.alloc(8);
  len.writeBigUInt64BE(BigInt(b.length));
  parts.push(len, b);
}

export function signingMessage(r: Json, binding: Json | null): Buffer {
  const caps = ((r.required_capabilities as string[]) ?? []).slice();
  for (const c of caps) if (typeof c !== "string" || !CAP_GRAMMAR.test(c)) throw new Error("capability fails the grammar");
  const norm = [...new Set(caps)].sort();
  const parts: Buffer[] = [Buffer.from(binding ? "sbo-policy-resource-v2" : "sbo-policy-resource-v1")];
  for (const f of [String(r.id ?? ""), String(Number(r.version ?? 0)), String(r.family ?? ""), String(r.compiler_version ?? ""), String(r.body_hash ?? ""), String(r.selectors_json ?? "")]) lp(parts, f);
  lp(parts, String(norm.length));
  for (const c of norm) lp(parts, c);
  if (binding) for (const k of ["org_id", "subject", "target"]) lp(parts, String(binding[k] ?? ""));
  return Buffer.concat(parts);
}

const sha256hex = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

export function sdkAppSubject(service: string, env: string): string {
  return "sdk-app:" + goTrimSpace(service ?? "").toLowerCase() + "|" + goTrimSpace(env ?? "");
}

export interface PolicyCheck {
  status: string;
  rejectCode: string;
  missing: string[];
  version: number;
  digest: string;
  judged: boolean;
  body: Json | null;
  /** The verified bound service (accepted only): the applies_to subject of every local check (finding M1), never the app's own service.name. */
  service: string;
}

/** What the SDK holds from setup for a policy pull: the pinned key hash, the
 *  organization and the app the key is bound to. The signed binding is
 *  compared with these, never with the unsigned answer alone. */
export interface SeamHeld {
  pin: string;
  orgId: string;
  service: string;
  environmentId: string;
}

/** The only policy family an SDK pull accepts. */
export const FAMILY = "admission.input";

/** Contract 2.2's steps over one 200 answer (policy-verify-cases.json). With
 *  no pin, org or bound service held, the pull is refused (no_pin) before
 *  anything is verified. */
export function verifyPolicy(
  resp: Json,
  held: SeamHeld,
  last: { version: number; digest: string } | null = null,
  advertised: string[] = ADVERTISED,
): PolicyCheck {
  const out: PolicyCheck = { status: "", rejectCode: "", missing: [], version: 0, digest: "", judged: false, body: null, service: "" };
  const r = resp.resource as Json | null | undefined;
  if (!r) return { ...out, status: "none" };
  const pin = held.pin ?? "";
  const orgId = held.orgId ?? "";
  if (!pin || !orgId || !goTrimSpace(held.service ?? "")) return { ...out, status: "no_pin", rejectCode: "no_pin" };
  const body = String(r.body ?? "");
  if (sha256hex(Buffer.from(body, "utf8")) !== r.body_hash) return { ...out, status: "verify_failed", rejectCode: "body_hash" };
  const pub = b64url(String(r.public_key ?? ""));
  if (sha256hex(pub) !== pin.trim().toLowerCase()) return { ...out, status: "key_changed", rejectCode: "key_changed" };
  const binding = (r.binding as Json | null | undefined) ?? null;
  // Go's crypto/ed25519.Verify, never node:crypto: the verdict must not
  // depend on the OpenSSL a Node build links (finding L2; ed25519go.ts).
  let ok = false;
  try {
    ok = ed25519VerifyGo(pub, signingMessage(r, binding), b64url(String(r.signature ?? "")));
  } catch {
    ok = false;
  }
  if (!ok) return { ...out, status: "verify_failed", rejectCode: "signature" };
  // Step 4: the signed binding names the held org and app; the unsigned
  // answer must name that same app (it never chooses the subject).
  const subject = sdkAppSubject(held.service, held.environmentId ?? "");
  const answered = sdkAppSubject(String(resp.service ?? ""), String(resp.environment_id ?? ""));
  if (!binding || binding.org_id !== orgId || binding.subject !== subject || binding.target || answered !== subject) {
    return { ...out, status: "verify_failed", rejectCode: "binding" };
  }
  if (r.family !== FAMILY || resp.family !== FAMILY) return { ...out, status: "verify_failed", rejectCode: "family" };
  const version = Number(r.version ?? 0);
  const digest = sha256hex(signingMessage(r, null));
  if (last && (version < last.version || (version === last.version && digest !== last.digest))) {
    return { ...out, status: "verify_failed", rejectCode: "version_replay" };
  }
  const p = planFor(body, advertised);
  if (p.outcome === "refuse_policy") return { ...out, status: "capability_mismatch", rejectCode: p.rejectCode, missing: p.missing };
  return { ...out, status: "accepted", version, digest, judged: p.outcome === "route_to_org", body: p.body, service: String(resp.service ?? "") };
}

// --- policy client ------------------------------------------------------------------------

export type SeamFetch = (method: string, url: string, headers: Record<string, string>, body?: string) => Promise<{ status: number; headers: Record<string, string>; body: string }>;

/** Pulls GET /v1/sdk/policy with ETag and holds the last accepted body; a
 *  refused delivery keeps it. The replay floor (the highest version accepted
 *  for the held subject) is read from floorPath at start and raised there on
 *  every accept (finding L1c). */
export class PolicyClient {
  etag = "";
  accepted: PolicyCheck | null = null;
  status = "none";
  rejectCode = "";
  missing: string[] = [];
  readonly pin: string;
  readonly orgId: string;
  floor: PolicyFloor | null = null;
  /** The newest published version already warned about. */
  private staleWarned = 0;
  constructor(
    readonly gateway: string,
    private readonly key: string,
    readonly held: SeamHeld,
    private readonly fetchFn: SeamFetch,
    private readonly log: (s: string) => void = () => {},
    readonly floorPath = "",
  ) {
    this.pin = held.pin;
    this.orgId = held.orgId;
    if (held.pin && held.orgId && goTrimSpace(held.service ?? "")) this.floor = readPolicyFloor(floorPath, this.floorKey());
  }

  get version(): number {
    return this.accepted?.version ?? 0;
  }

  private floorKey(): string {
    return policyFloorKey(this.held.orgId, sdkAppSubject(this.held.service, this.held.environmentId ?? ""));
  }

  private raiseFloor(version: number, digest: string): void {
    if (this.floor && this.floor.version === version && this.floor.digest === digest) return;
    this.floor = { version, digest };
    try {
      writePolicyFloor(this.floorPath, this.floorKey(), this.floor);
    } catch (e) {
      this.log(
        `superbased: the accepted policy version could not be recorded in ${this.floorPath} (${String(e)}), so a restart does not remember it; check that folder is writable (see ${DOCS_POLICY})`,
      );
    }
  }

  async refresh(): Promise<string> {
    const h: Record<string, string> = { Authorization: "Bearer " + this.key, Accept: "application/json" };
    if (this.etag) h["If-None-Match"] = this.etag;
    let res;
    try {
      res = await this.fetchFn("GET", this.gateway + "/v1/sdk/policy?family=admission.input", h);
    } catch (e) {
      this.log(`superbased: the AI app policy could not be fetched (${String(e)}); requests go to the organization's check until it can (see ${DOCS_POLICY})`);
      return this.status;
    }
    if (res.status === 304) return this.status;
    if (res.status !== 200) {
      this.log(`superbased: the organization answered ${res.status} to the policy pull; requests go to the organization's check (see ${DOCS_POLICY})`);
      return this.status;
    }
    let resp: Json;
    try {
      resp = JSON.parse(res.body) as Json;
    } catch {
      return this.status;
    }
    const v = verifyPolicy(resp, this.held, this.floor);
    this.status = v.status;
    this.rejectCode = v.rejectCode;
    this.missing = v.missing;
    const etag = Object.entries(res.headers).find(([k]) => k.toLowerCase() === "etag")?.[1] ?? "";
    if (v.status === "accepted") {
      this.accepted = v;
      this.etag = etag;
      this.raiseFloor(v.version, v.digest);
    } else if (v.status === "none") {
      this.accepted = null;
      this.etag = etag;
    } else if (v.status === "no_pin") this.log(NO_PIN_WARNING);
    else if (v.status === "key_changed") this.log(KEY_CHANGED_WARNING);
    else if (v.status === "capability_mismatch") {
      this.log(refusalMessage(v.rejectCode, v.missing));
      // A signed delivery this SDK cannot run while an older one stays in
      // force: the organization published a newer version (contract 2.7).
      const pub = Number((resp.resource as Json | null)?.version ?? 0);
      if (this.accepted && pub > this.accepted.version && pub > this.staleWarned) {
        this.staleWarned = pub;
        this.log(staleLine(this.accepted.version, pub));
      }
    }
    return v.status;
  }
}

// --- lease client (2.3) ----------------------------------------------------------------------

interface Lease {
  lease_id: string;
  slice_tokens: number;
  spent_tokens: number;
  expires_at: string;
  enforcement?: string;
}

export interface LeaseAnswer {
  renew_every_ms?: number;
  skew_ms?: number;
  leases?: Lease[];
  strict_caps?: Json[];
  refused?: { code: string }[];
}

/** Token-cap slices from POST /v1/sdk/lease. check() says where a request goes. */
export class LeaseClient {
  leases: Lease[] = [];
  strict: Json[] = [];
  refused: { code: string }[] = [];
  skewMs = 2000;
  renewMs = 10000;
  /** The org answered an acquire. Until it has (the lease route absent on an
   *  older org server, a 503 lease_unavailable, the network), every request
   *  goes to the org check, so the app's caps are never decided without the
   *  org (contract 2.3); an acquire is retried at most once per renew
   *  interval. */
  confirmed = false;
  private renewedAt = 0;
  private triedAt: number | null = null;
  constructor(
    private readonly post: (body: Json) => Promise<LeaseAnswer | null>,
    readonly instanceId: string,
    private readonly clock: () => number = () => Date.now(),
  ) {}

  private apply(a: LeaseAnswer): void {
    this.leases = (a.leases ?? []).map((x) => ({ ...x }));
    this.strict = a.strict_caps ?? [];
    this.refused = a.refused ?? [];
    this.skewMs = a.skew_ms || this.skewMs;
    this.renewMs = a.renew_every_ms || this.renewMs;
    this.renewedAt = this.clock();
    this.confirmed = true;
  }

  private spent(): Json[] {
    return this.leases.map((x) => ({ lease_id: x.lease_id, spent_tokens: x.spent_tokens || 0 }));
  }

  async acquire(): Promise<boolean> {
    this.triedAt = this.clock();
    const a = await this.post({ op: "acquire", instance_id: this.instanceId });
    if (!a) {
      this.confirmed = false;
      return false;
    }
    this.apply(a);
    return true;
  }

  async renew(): Promise<boolean> {
    const a = await this.post({ op: "renew", instance_id: this.instanceId, leases: this.spent() });
    if (!a) return false;
    this.apply(a);
    return true;
  }

  async release(): Promise<void> {
    const s = this.spent();
    this.leases = [];
    if (s.length) await this.post({ op: "release", instance_id: this.instanceId, leases: s });
  }

  async check(): Promise<[string, string, string]> {
    const now = this.clock();
    if (!this.confirmed) {
      if (this.triedAt === null || now - this.triedAt >= this.renewMs) await this.acquire();
      if (!this.confirmed) return ["org", "", ""];
    }
    if (this.leases.length && now - this.renewedAt >= this.renewMs) await this.renew();
    if (this.strict.length || this.refused.some((r) => r.code === "holders_full")) return ["org", "", ""];
    if (this.refused.some((r) => r.code === "cap_exhausted")) return ["deny", CAP_EXHAUSTED_REASON, ""];
    const expired = this.leases.filter((x) => !(now < Date.parse(x.expires_at) - this.skewMs));
    if (expired.length && !(await this.renew())) {
      return expired.some((x) => (x.enforcement || "hard") === "hard") ? ["deny", LEASE_EXPIRED_REASON, ""] : ["allow", "", "lease_unconfirmed"];
    }
    if (this.leases.some((x) => (x.spent_tokens || 0) >= (x.slice_tokens || 0))) {
      await this.release();
      const ok = await this.acquire();
      if (!ok || this.leases.length || this.strict.length || this.refused.length) return this.check();
    }
    return ["local", "", ""];
  }

  record(tokens: number): void {
    for (const x of this.leases) x.spent_tokens = (x.spent_tokens || 0) + Math.max(0, Math.floor(tokens));
  }
}

/** The AI Apps seam lines setup writes after dashboard_url, in this order, each only when set. */
export function seamCredentialLines(admissionRoute: string, policyKeyPin: string, orgId: string, service = "", environmentId = ""): string[] {
  return (
    [
      ["policy_key_pin", policyKeyPin],
      ["org_id", orgId],
      ["service", service],
      ["environment_id", environmentId],
      ["admission_route", admissionRoute],
    ] as const
  )
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${v}`);
}
