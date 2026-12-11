// The staff Deletions screen's pure logic (the web twins of `observer-cloud
// deletions status`, `dry-run` and `resume`; routes in
// internal/cloudserver/api/staffdeletions.go and portal_deletion.go). The
// server stays the gate: what can be resumed is what it resumes (a blocked
// request), and the role and the passkey's freshness are its checks.

/** The block reasons the driver writes (orgdeletion's Reason* words), in
 *  words, with what fixes each before a resume. */
export const BLOCK_REASONS: Record<string, { label: string; fix: string }> = {
  billing_seam_unwired: {
    label: "Billing seam not wired",
    fix: "The worker has no Paddle API key, so it cannot cancel the org's subscription. Give the worker its key, then resume.",
  },
  billing_cancel_refused: {
    label: "Paddle refused the cancellation",
    fix: "Paddle refused to cancel the subscription (the error class says why). Settle it in Paddle, then resume.",
  },
  identity_seam_unwired: {
    label: "Identity seam not wired",
    fix: "The worker has no WorkOS API key, so it cannot delete the person's sign-in. Give the worker its key, then resume.",
  },
  host_refused: {
    label: "The host refused an intent",
    fix: "The org's host parked an intent. Fix the host and requeue the intent, then resume.",
  },
  host_purge_overdue: {
    label: "The host's purge is overdue",
    fix: "The host did not acknowledge the purge in time. Check the host; a resume gives it another grace period.",
  },
  deactivation_overdue: {
    label: "Member deactivation is overdue",
    fix: "A host did not acknowledge removing the person. Check the host and resume, or resume past the wait if it never will.",
  },
  deactivation_refused: {
    label: "A host refused the deactivation",
    fix: "A host refused to remove the person. Fix the host and resume, or resume past the wait if it never will.",
  },
  followup_unverified: {
    label: "Follow-up does not match an account deletion",
    fix: "The follow-up names no finished account deletion of its account. Investigate before resuming; nothing was removed for it.",
  },
};

/** blockReason is a block reason in words (the raw word when unknown). */
export function blockReason(reason: string | undefined): { label: string; fix: string } {
  if (!reason) return { label: "-", fix: "" };
  return BLOCK_REASONS[reason] ?? { label: reason, fix: "Fix what the reason names, then resume." };
}

export interface DeletionRow {
  kind: "org" | "account";
  request_id: string;
  org_id?: string;
  state: string;
  step: string;
  done_at?: string;
}

/** canResume: only a blocked request is resumed (the server answers 404
 *  for any other). */
export function canResume(d: DeletionRow): boolean {
  return d.state === "blocked";
}

/** offersSkipWait: an account follow-up blocked at await_deactivate can be
 *  moved past the wait (`deletions resume --skip-deactivation-wait`). */
export function offersSkipWait(d: DeletionRow): boolean {
  return d.kind === "account" && d.state === "blocked" && d.step === "await_deactivate";
}

/** hasDryRun: the dry run is of an org deletion, by its org. */
export function hasDryRun(d: DeletionRow): boolean {
  return d.kind === "org" && !!d.org_id;
}

/** isOpen: not finished. */
export function isOpen(d: DeletionRow): boolean {
  return d.state !== "done" && d.step !== "done";
}

/** deletionSummary counts open and blocked requests for the card's line. */
export function deletionSummary(rows: DeletionRow[]): string {
  const open = rows.filter(isOpen).length;
  const blocked = rows.filter((d) => d.state === "blocked").length;
  const parts = [`${open} open`];
  if (blocked > 0) parts.push(`${blocked} blocked`);
  parts.push(`${rows.length - open} finished`);
  return parts.join(", ");
}

/** coolingOffText renders the dry run's cooling-off window in days. */
export function coolingOffText(seconds: number): string {
  if (!seconds || seconds <= 0) return "none";
  const days = seconds / 86400;
  return Number.isInteger(days) ? `${days} day${days === 1 ? "" : "s"}` : `${Math.round(days * 10) / 10} days`;
}

/** passkeySummary is the passkey list's line: active count, and the CLI's
 *  advice to hold a backup below two. */
export function passkeySummary(active: number, total: number): string {
  const base = `${active} active of ${total}`;
  return active < 2 ? `${base}: register a backup passkey (observer-cloud staff enrol --staff-id)` : base;
}
