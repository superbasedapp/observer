// policyFamilies.ts - pure helpers for Settings > Enrolment "Policy families",
// the dashboard twin of `observer org policy` (docs/policy-families.md). No
// imports besides types, so it runs under plain node:test.
//
// Every word here comes from a closed vocabulary the daemon sends (class,
// state, pending, decided_by) or from this machine itself (its config path,
// its own record error); nothing the organization wrote is rendered.

export type PolicyFamilyClass = "unenrolled" | "individual" | "managed_no_consent" | "team" | "owner";
export type PolicyFamilyState = "accepted_enforce" | "accepted" | "declined" | "not_accepted";
export type PolicyFamilyPending = "none" | "accept_enforce" | "accept" | "ask";

export type PolicyFamilyRow = {
  family: string;
  published: boolean;
  published_version?: number;
  state: PolicyFamilyState;
  decided_by?: string;
  pending: PolicyFamilyPending;
  accept_key: string;
  preauth_key: string;
  // grant_governs: the verified grant's authority governs the family, so an
  // automatic accept also allows enforce mode for it.
  grant_governs?: boolean;
};

export type PolicyFamiliesStatus = {
  class: PolicyFamilyClass;
  org_name?: string;
  team_choice?: "" | "accept_published" | "declined";
  config_path: string;
  published_known: boolean;
  families: PolicyFamilyRow[];
  // owner_disclosure: the one-time "your own organization" notice, shown
  // until answered; nothing is accepted automatically before then.
  owner_disclosure?: boolean;
  // record_error / repair_command: this machine's decision record cannot be
  // read, so nothing is accepted automatically or recorded until repaired.
  record_error?: string;
  repair_command?: string;
  // auto_accepted: families accepted automatically for this enrolment that
  // the lists still carry.
  auto_accepted?: string[];
};

export type PolicyFamiliesResponse = { confirm_token: string; status: PolicyFamiliesStatus };

export type PolicyFamilyRequest = {
  action: "accept" | "decline";
  family?: string;
  enforce?: boolean;
  published?: boolean;
  remove_auto_accepted?: boolean;
};

export type PolicyFamilyResult = {
  status: PolicyFamiliesStatus;
  changed: boolean;
  families?: string[];
  applies_live: boolean;
  released?: string[];
};

export type Tone = "success" | "warn" | "neutral" | "info";

// CLASS_TEXT words the node's class (one row per class).
export const CLASS_TEXT: Record<PolicyFamilyClass, string> = {
  unenrolled: "This machine is not enrolled, so no organization publishes policy to it. These lists are yours alone.",
  individual: "Individual enrolment: nothing is accepted automatically; these lists are yours alone.",
  managed_no_consent:
    "This machine has not accepted your organization's governance grant, so nothing is accepted automatically. Decide per family below.",
  owner:
    "This is your own organization (you are its only admin and developer, as its signed grant states), so every family it publishes is accepted here automatically, with enforcement for the families your grant's authority governs. Decline one to opt it out.",
  team: "Team organization: you decide what this machine accepts.",
};

// OWNER_DISCLOSURE is the one-time notice for an owner machine that was never
// told (it enrolled from a surface that did not say so, or was raised to the
// owner class after an upgrade).
export const OWNER_DISCLOSURE =
  "New: your organization's signed grant says it is your own. This machine can accept every policy family it publishes automatically, with enforcement for the families your grant's authority governs. Nothing is accepted until you choose.";

// TEAM_TEXT words a team node's one-time answer.
export const TEAM_TEXT: Record<"" | "accept_published" | "declined", string> = {
  "": "Not answered yet. Accept every family your organization publishes (with enforcement, now and later), or accept none automatically and decide per family.",
  accept_published: "You chose to accept, with enforcement, every family your organization publishes.",
  declined: "You chose to accept nothing automatically. Per-family decisions below still apply.",
};

// STATE_VIEW words and tones a family's state.
export const STATE_VIEW: Record<PolicyFamilyState, { text: string; tone: Tone }> = {
  accepted_enforce: { text: "accepted, enforce allowed", tone: "success" },
  accepted: { text: "accepted, enforce not allowed", tone: "info" },
  declined: { text: "declined", tone: "neutral" },
  not_accepted: { text: "not accepted", tone: "warn" },
};

// PENDING_TEXT words what happens next, when anything does.
export const PENDING_TEXT: Record<PolicyFamilyPending, string | null> = {
  none: null,
  accept_enforce: "accepted automatically at the next delivery",
  accept: "accepted automatically at the next delivery (enforce not authorized by your grant)",
  ask: "waiting for your answer",
};

// DECIDED_BY_TEXT words who decided.
export const DECIDED_BY_TEXT: Record<string, string> = {
  owner_auto: "automatically (your own organization)",
  team_once: "your one-time answer",
  operator: "you",
  enrolment: "your answer at enrolment",
};

export function decidedByText(by: string | undefined): string {
  if (!by || !Object.hasOwn(DECIDED_BY_TEXT, by)) return "-";
  return DECIDED_BY_TEXT[by];
}

export function publishedText(r: PolicyFamilyRow): string {
  if (!r.published) return "not published";
  return r.published_version ? `published v${r.published_version}` : "published";
}

// sortRows puts published families first, then by name.
export function sortRows(rows: PolicyFamilyRow[] | null | undefined): PolicyFamilyRow[] {
  return [...(rows ?? [])].sort((a, b) => Number(b.published) - Number(a.published) || a.family.localeCompare(b.family));
}

// needsAttention is a published family this machine does not run with
// enforcement and will not accept on its own.
export function needsAttention(r: PolicyFamilyRow): boolean {
  return (
    r.published && r.state !== "accepted_enforce" && r.state !== "declined" && r.pending !== "accept_enforce" && r.pending !== "accept"
  );
}

// remedyCommand is the CLI line that accepts a family with enforcement.
export function remedyCommand(family: string): string {
  return `observer org policy accept ${family} --enforce`;
}

// remedyConfig is the hand edit: the family added to the two keys.
export function remedyConfig(r: PolicyFamilyRow): string {
  return `[org_client.policy] ${r.accept_key} and ${r.preauth_key}: add "${r.family}"`;
}

// showTeamQuestion: the one-time question shows for an unanswered team.
export function showTeamQuestion(st: PolicyFamiliesStatus): boolean {
  return st.class === "team" && !st.team_choice && !st.record_error;
}

// showOwnerDisclosure: the one-time owner notice shows until answered.
export function showOwnerDisclosure(st: PolicyFamiliesStatus): boolean {
  return st.class === "owner" && !!st.owner_disclosure && !st.record_error;
}

// showRemoveAutoAccepted: after "accept none automatically", offer to remove
// the families that were accepted automatically before.
export function showRemoveAutoAccepted(st: PolicyFamiliesStatus): boolean {
  return st.team_choice === "declined" && (st.auto_accepted ?? []).length > 0 && !st.record_error;
}

// resultLine says what a decide did and when it takes effect.
export function resultLine(res: PolicyFamilyResult): string {
  if (!res.changed) return "Nothing changed in config.toml.";
  const released = (res.released ?? []).length
    ? ` Removed ${(res.released ?? []).join(", ")}: the enrolment that accepted them automatically has ended.`
    : "";
  const what = `Updated ${res.status.config_path} for ${(res.families ?? []).join(", ") || "the families"}.${released}`;
  return res.applies_live
    ? `${what} The running daemon applies this within a few seconds; no restart is needed.`
    : `${what} No daemon is running on this machine; it applies when you run observer start.`;
}
