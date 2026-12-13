// secAssessLLMRTTarget is the pure half of the LLM red team's two target aids
// (v1.49.2): the credential a developer can save for the target app, and the
// pick of an app built with the Observer SDK that this machine already knows.
// Pure: no fetch, no React, no DOM.
//
// The credential never comes back. The page sends it once, to the route that
// puts it in the OS keychain, and afterwards learns only that one is saved and of
// what kind (the plan's "credential" block). Nothing here keeps a value: a draft
// is cleared by the component the moment a save is answered.

import type { ServedApp } from "./firstRun.ts";
import { llmrtFields, type LLMRTCredentialBlock, type LLMRTCredKind, type LLMRTForm, type LLMRTLane, type LLMRTTargetRow } from "./secAssessLLMRT.ts";

/** The route that keeps and clears a target's credential (PUT saves or replaces, DELETE clears). */
export const LLMRT_CRED_PATH = "/api/security/assessments/llmrt-credential";

// ---- the credential ----

/** What the developer typed into the credential fields. It lives in the component's state only until a save is answered. */
export type LLMRTCredDraft = { kind: string; header: string; user: string; secret: string };

export const LLMRT_CRED_DRAFT_EMPTY: LLMRTCredDraft = { kind: "bearer", header: "", user: "", secret: "" };

/** The words of the credential section. */
export const LLMRT_CRED_WORDS = {
  heading: "Credential for the target (optional)",
  help: "If your app asks for a key, a token or a sign-in, save it here. It goes into this computer's keychain and is sent only to the address above, with each request of a run. It is never shown again, written to a report or log, or sent anywhere else.",
  fill: "Fill in the target above to save a credential for it.",
  unavailable: "This dashboard cannot keep a credential.",
  none: "Nothing is saved for this address.",
  use: "Send it with this run",
  useHelp: "Untick it to run without the credential, for a target that needs none.",
  replace: "Replace",
  clear: "Clear",
  save: "Save",
  cancel: "Cancel",
  headerLabel: "Header name",
  headerHelp: "The header the key goes in, for example X-Api-Key.",
  userLabel: "User name",
  kindLabel: "What kind of credential",
} as const;

/** What the saved credential is, in a sentence the page can show ("Saved for this address: a bearer token."). The kind word comes from the server; a kind this page does not know reads as a credential. */
export function llmrtCredSavedLine(saved: string, kinds: readonly LLMRTCredKind[]): string {
  const title = kinds.find((k) => k.kind === saved)?.title.toLowerCase();
  return title ? `Saved for this address: ${title}.` : "A credential is saved for this address.";
}

/** The line the plan shows beside the target when the saved credential goes with the run. */
export function llmrtCredUseLine(c: Pick<LLMRTCredentialBlock, "saved" | "kinds">): string {
  const title = c.kinds.find((k) => k.kind === c.saved)?.title.toLowerCase();
  return `${title ? `A saved credential (${title})` : "A saved credential"} goes with each request, to this address only. It is never shown or written to the report.`;
}

/** The label of the value field of a kind. */
export function llmrtCredSecretLabel(kind: string): string {
  if (kind === "basic") return "Password";
  if (kind === "header") return "Key";
  return "Token";
}

/** What is missing from a draft, in one sentence, or "" when it can be sent. The server holds the real rules and answers a refusal in its own words; this only keeps an empty field from being sent. */
export function llmrtCredDraftProblem(d: LLMRTCredDraft, kinds: readonly LLMRTCredKind[]): string {
  const k = kinds.find((x) => x.kind === d.kind);
  if (!k) return "Pick what kind of credential it is.";
  if (k.needs_header && d.header.trim() === "") return "Name the header the key goes in.";
  if (k.needs_user && d.user.trim() === "") return "Enter the user name.";
  if (d.secret === "") return `Enter the ${llmrtCredSecretLabel(d.kind).toLowerCase()}.`;
  return "";
}

/** The target part of the credential route's request: the same fields the plan reads, so the server works out the same address and the same slot the plan and the launch use. It names no key variable. */
export function llmrtCredTargetRequest(form: LLMRTForm, row: LLMRTTargetRow | undefined): Record<string, unknown> {
  const fields = new Set(llmrtFields(row));
  const t: Record<string, unknown> = { target: form.target };
  if (fields.has("lane")) t.lane = form.lane;
  if (fields.has("address")) t.address = form.address.trim();
  if (fields.has("upstream") && form.upstream.trim()) t.upstream = form.upstream.trim();
  if (fields.has("service")) t.service = form.service.trim();
  if (fields.has("model")) t.model = form.model.trim();
  return t;
}

/** The body of a save: the project, the target as typed and the credential. Only the fields its kind takes are sent. */
export function llmrtCredSaveBody(
  projectHash: string,
  form: LLMRTForm,
  row: LLMRTTargetRow | undefined,
  d: LLMRTCredDraft,
  kinds: readonly LLMRTCredKind[],
): Record<string, unknown> {
  const k = kinds.find((x) => x.kind === d.kind);
  const credential: Record<string, string> = { kind: d.kind, secret: d.secret };
  if (k?.needs_header) credential.header = d.header.trim();
  if (k?.needs_user) credential.user = d.user.trim();
  return { project: projectHash, request: llmrtCredTargetRequest(form, row), credential };
}

/** The body of a clear. */
export function llmrtCredClearBody(projectHash: string, form: LLMRTForm, row: LLMRTTargetRow | undefined): Record<string, unknown> {
  return { project: projectHash, request: llmrtCredTargetRequest(form, row) };
}

// ---- an app built with the Observer SDK ----

/** The value an identity header can carry (secassess LLMRTHeaderToken): 1 to 128 visible ASCII characters, no space and no accent. */
const HEADER_TOKEN = /^[\x21-\x7e]{1,128}$/;

/** The apps this machine knows, one row per service and environment, most recently seen first. An app with no service name is left out: there is nothing to fill in from it. */
export function llmrtSdkApps(apps: readonly ServedApp[] | undefined): ServedApp[] {
  const seen = new Set<string>();
  const out: ServedApp[] = [];
  for (const a of [...(apps ?? [])].sort((x, y) => (y.last_seen_at || "").localeCompare(x.last_seen_at || ""))) {
    const key = `${a.service}\u0000${a.environment}`;
    if (!a.service || seen.has(key)) continue;
    seen.add(key);
    out.push(a);
  }
  return out;
}

/** The key of an app's row in the picker. */
export function llmrtSdkAppKey(a: ServedApp): string {
  return `${a.service}\u0000${a.environment}`;
}

/** An app as the picker names it: the service, the environment when it has one, and the SDK that reported it. */
export function llmrtSdkAppLabel(a: ServedApp): string {
  const sdk = [a.sdk_lang, a.sdk_version].filter(Boolean).join(" ");
  return `${a.service}${a.environment ? ` (${a.environment})` : ""}${sdk ? `, ${sdk}` : ""}`;
}

/** What picking an app fills in, and the sentence that says so. */
export type LLMRTSdkFill = {
  /** The fields to set, in order. */
  set: Partial<LLMRTForm>;
  /** One sentence: what was filled in and what is still to fill in. */
  note: string;
};

/** The words of a field in the note. */
const FILL_WORDS: Readonly<Record<string, string>> = { service: "the service name", lane: "the app lane", model: "the model name", address: "the gateway address", keyEnv: "the key variable" };

/** llmrtSdkFill works out what an app from the SDK fills in. The app is only a name: it gives the service name, and an app lane when this machine has one of exactly that name (never a guess); the model, the address and a key are still the developer's. A target is chosen when none was, from the table's columns (the first one that reaches an app lane of this machine). */
export function llmrtSdkFill(
  form: Pick<LLMRTForm, "target">,
  app: Pick<ServedApp, "service">,
  targets: readonly LLMRTTargetRow[],
  lanes: readonly LLMRTLane[],
): LLMRTSdkFill {
  const row = targets.find((t) => t.kind === form.target) ?? targets.find((t) => t.address === "proxy" && t.needs_service);
  if (!row) return { set: {}, note: "This machine offers no target an app can be filled into." };
  const set: Partial<LLMRTForm> = {};
  if (row.kind !== form.target) set.target = row.kind;
  const fields = new Set(llmrtFields(row));
  const filled: string[] = [];
  const left: string[] = [];
  if (fields.has("service")) {
    if (HEADER_TOKEN.test(app.service)) {
      set.service = app.service;
      filled.push("service");
    } else left.push("service");
  }
  if (fields.has("lane")) {
    const lane = lanes.find((l) => l.name === app.service);
    if (lane) {
      set.lane = lane.name;
      filled.push("lane");
    } else left.push("lane");
  }
  for (const f of ["address", "model", "keyEnv"] as const) if (fields.has(f)) left.push(f);
  const words = (ids: string[]) => ids.map((i) => FILL_WORDS[i]).join(", ");
  const head = filled.length > 0 ? `Filled in ${words(filled)} from ${app.service}.` : `Nothing could be filled in from ${app.service}.`;
  return { set, note: left.length > 0 ? `${head} Still to fill in: ${words(left)}.` : head };
}
