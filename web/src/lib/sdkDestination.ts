// sdkDestination - the pure half of Settings > Observability "SDK data
// destination" and "Changes waiting for you" (Plane A build-out lane B6,
// W2-7 ruling D18, W2-8 ruling D19). The contract is
// docs/plans/plane-a-sdk-buildout/contracts/destination.md.
//
// GET /api/sdk/destination answers the same body the superbased SDKs read:
// the machine default, where local and online data go and whether this
// machine holds an SDK key. It never carries the key.

/** The explicit destinations; "" is "the default". */
export type SdkDestination = "local" | "online" | "both";
export type SdkDestinationChoice = "" | SdkDestination;

/** GET /api/sdk/destination (api_version 1). */
export type SdkDiscovery = {
  api_version: number;
  destination: SdkDestination;
  source: "config" | "default_signed_in" | "default_not_signed_in";
  configured: SdkDestinationChoice;
  signed_in: boolean;
  local: {
    enabled: boolean;
    otlp_traces_url: string;
    otlp_logs_url: string;
    otlp_metrics_url: string;
    admission_url: string;
  };
  online: {
    gateway_url: string;
    gateway_url_source: "" | "config" | "org";
    credential_present: boolean;
    credential_file: string;
    cred_id: string;
    key_id: string;
    scopes: string[];
    signals: string[];
    workspace_id: string;
    environment_id: string;
    org_id: string;
    minted_at: string;
    expires_at: string;
    /** Where the held key came from ("" when none is held; absent from a
     *  daemon older than lane sdk-use-key, read as a sign-in key). */
    key_origin?: "" | "sign_in" | "admin_issued";
    /** The organization's own dashboard base for the held key, for links to
     *  an app's trace (`<dashboard_url>/trajectories?trace=<id>`); "" when
     *  unknown, absent from an older daemon. Never where the key goes. */
    dashboard_url?: string;
    /** The app (service.name) the held sign-in key is bound to; "" when
     *  unbound or unknown, absent from an older daemon (finding AE-2). */
    bound_service?: string;
  };
  warnings: string[];
};

/** adminIssued: the held key is one an admin issued, installed with
 *  `observer sdk use-key` or the "Use an SDK key from my admin" form. This
 *  machine never revokes it (it is the admin's), so the card offers Remove,
 *  not Revoke. */
export function adminIssued(d: Pick<SdkDiscovery, "signed_in" | "online"> | null | undefined): boolean {
  return !!d?.signed_in && d.online.key_origin === "admin_issued";
}

/** The body POST /api/sdk/credential takes to sign in: the app the key is
 *  bound to (its service.name), "" for a key bound to no app. */
export type SignInBody = { app: string };

/** signInBody validates the "App this key is for" field the way `observer
 *  sdk sign-in --app` does (sdkcredsvc.SignInApp; the daemon checks again):
 *  one app per key (a machine holds one key, and the organization refuses
 *  a bound key's data for any other app), names compared trimmed and in
 *  lower case, at most 200 characters. */
export function signInBody(app: string): { body: SignInBody } | { error: string } {
  const names = new Set(
    app
      .split(",")
      .map((n) => n.trim().toLowerCase())
      .filter((n) => n !== ""),
  );
  if (names.size > 1) {
    return { error: "Name one app: this machine holds one SDK key, and a key speaks for one app. Give each other app its own key." };
  }
  if ([...names].some((n) => n.length > 200)) return { error: "The app name is longer than 200 characters; use the app's service.name." };
  return { body: { app: app.trim() } };
}

/** keyAppText says which app the held sign-in key speaks for, and for an
 *  unbound one what to do; null for an admin-issued key (its binding is the
 *  admin's) or when no key is held. */
export function keyAppText(d: { signed_in: boolean; online: Partial<SdkDiscovery["online"]> } | null | undefined): string | null {
  if (!d?.signed_in || d.online.key_origin === "admin_issued") return null;
  const app = d.online.bound_service ?? "";
  if (app) return `Bound to the app ${app}.`;
  return "This key is not bound to an app, so your organization may refuse its admission checks (key_not_bound), and policy pulls and budget leases need a bound key. Enter the app's service.name and get a new key.";
}

/** signInNote is what the card says after a sign-in: the plain line, then
 *  the daemon's notes about the key's app (sdkcredsvc.SignInNotes). */
export function signInNote(notes: string[] | undefined): string {
  return ["Signed in: your SDK key is on this machine.", ...(notes ?? [])].join(" ");
}

/** The body POST /api/sdk/credential/key takes. */
export type InstallKeyBody = { key: string; gateway_url: string };

/** installKeyRules: what the form checks before sending, in order (the
 *  server checks again: sdkcredsvc.InstallKey). No message ever repeats the
 *  key. */
const installKeyRules: { error: string; breaks: (key: string, gateway: string) => boolean }[] = [
  { error: "Paste the SDK key your admin gave you.", breaks: (k) => k === "" },
  { error: "The key is one piece, <key_id>.<secret>, with no spaces or line breaks.", breaks: (k) => /\s/.test(k) },
  { error: "Paste only the key, without SUPERBASED_API_KEY= or a header name.", breaks: (k) => /[=:]/.test(k) },
  { error: "That is not an SDK key: an SDK key is <key_id>.<secret>.", breaks: (k) => !/^[A-Za-z0-9_-]+\.[\x21-\x7e]+$/.test(k) },
  { error: "Enter your organization's gateway address (the admin's dialog shows it beside the key).", breaks: (_, g) => g === "" },
  {
    error: "The gateway address must start with https:// (plain http only to this machine).",
    breaks: (_, g) => !/^https:\/\//i.test(g) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?\/?$/i.test(g),
  },
];

/** installKeyBody validates the form and builds the request, or returns the
 *  first problem to show. */
export function installKeyBody(key: string, gateway: string): { body: InstallKeyBody } | { error: string } {
  const k = key.trim();
  const g = gateway.trim().replace(/\/+$/, "");
  for (const r of installKeyRules) {
    if (r.breaks(k, g)) return { error: r.error };
  }
  return { body: { key: k, gateway_url: g } };
}

/** One settings proposal an AI agent filed (GET /api/config/proposals). */
export type SettingsProposal = {
  id: number;
  key: string;
  value: string;
  prev_value: string;
  category: string;
  reason: string;
  requested_by: string;
  note: string;
  status: "pending" | "approved" | "rejected" | "superseded";
  created_at: string;
  decided_at?: string;
  decided_by?: string;
};

export type SettingsProposalsResponse = { proposals: SettingsProposal[]; confirm_token?: string };

/** The choices the card offers, in order, with their plain words. */
export const DESTINATION_CHOICES: { value: SdkDestinationChoice; label: string; help: string }[] = [
  { value: "", label: "Default", help: "This machine when you are not signed in; this machine and your organization when you are." },
  { value: "local", label: "This machine", help: "An app's data stays on this machine." },
  { value: "online", label: "Your organization", help: "An app's data goes to your organization's gateway only." },
  { value: "both", label: "Both", help: "An app's data goes to this machine and to your organization." },
];

/** destinationLabel is the plain name of a resolved destination. */
export function destinationLabel(d: SdkDestinationChoice): string {
  return DESTINATION_CHOICES.find((c) => c.value === d)?.label ?? d;
}

/** sendsOnline mirrors config.SDKDestinationSendsOnline: online and both
 * send an app's data off this machine, which is why saving them asks for
 * confirmation and an agent can only propose them. */
export function sendsOnline(d: SdkDestinationChoice): boolean {
  return d === "online" || d === "both";
}

/** sourceText says why the machine default is what it is. */
export function sourceText(d: SdkDiscovery): string {
  switch (d.source) {
    case "config":
      return "you chose it";
    case "default_signed_in":
      return "the default while you are signed in";
    default:
      return "the default while you are not signed in";
  }
}

/** CATEGORY_LABELS name a proposal's D19 category in plain words. */
const CATEGORY_LABELS: Record<string, string> = {
  guard: "Guard",
  capture_content: "What is captured",
  sharing: "What is shared",
  egress: "Where requests go",
  admission_mode: "Admission",
  budget: "Budgets",
  destination_online: "SDK destination",
  sensitive: "Sensitive setting",
};

export function categoryLabel(c: string): string {
  return CATEGORY_LABELS[c] ?? (c || "Setting");
}

/** pendingProposals keeps the rows still waiting, oldest first. */
export function pendingProposals(rows: SettingsProposal[] | undefined | null): SettingsProposal[] {
  return (rows ?? []).filter((p) => p.status === "pending").sort((a, b) => a.id - b.id);
}

/** requesterLabel is "an AI agent (claude-code)" for "mcp:claude-code". */
export function requesterLabel(who: string): string {
  if (who === "mcp") return "an AI agent";
  if (who.startsWith("mcp:")) return `an AI agent (${who.slice(4)})`;
  return who || "an AI agent";
}

/**
 * sdkKeyNudge is the line Settings > AI Apps shows next to "Get my SDK key"
 * when this machine is connected to an organization but holds no SDK key
 * (U-26): enrolment and the SDK key are separate steps, and nothing used to
 * point from one to the other. null when there is nothing to say (not
 * connected, already signed in, or the discovery has not answered).
 */
export function sdkKeyNudge(d: Pick<SdkDiscovery, "signed_in"> | null | undefined, enrolled: boolean, orgName: string): string | null {
  if (!d || d.signed_in || !enrolled) return null;
  const org = orgName.trim() || "your organization";
  return `This machine is connected to ${org}, but your SDK key is separate. Get it so your apps can send their data to ${org}.`;
}
