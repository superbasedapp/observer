// secretCheck.ts: the client of a secret finding's "Check if this still
// works" (component security.secret-check, security gap closure plan lane
// S9). One request to the key's own issuer, started by a person from the
// finding's drawer; the dashboard never sees the value, only the verdict.

import type { SecFix } from "./reasonFix";

export const SECRET_CHECK_PATH = "/api/security/secret-check";
export const SECRET_CHECK_ACCEPT_PATH = "/api/security/secret-check/accept";
export const SECRET_CHECK_RUN_PATH = "/api/security/secret-check/run";

/** One issuer with its own accept: accepting one never lets a check send a
 *  key to another. */
export type SecretCheckIssuer = {
  id: string;
  name: string;
  revoke_url: string;
  /** The finding rules whose keys this issuer checks ("secret.github_pat", ...). */
  rules: string[];
  accepted: boolean;
  accepted_at?: string;
  accepted_on?: string;
  accept_text: string;
};

export type SecretCheckState = {
  selected: boolean;
  /** Why a selected check may not run here (an organization has not allowed it). */
  blocked?: string;
  /** Why the check cannot run here, with its fix (turn it on, or the
   *  organization's setting and a request). */
  fix?: SecFix;
  issuers: SecretCheckIssuer[];
  /** Generic assignment rules ("secret.secret_assignment", ...): the value's
   *  own shape decides the issuer once it is read again, or none. */
  generic_rules: string[];
};

export type SecretCheckResult = {
  finding_id: string;
  issuer?: string;
  issuer_name?: string;
  verdict: "works" | "refused" | "unknown";
  reason: string;
  sent: boolean;
  words: string;
  revoke_url?: string;
  file?: string;
  checked_at: string;
};

/** The short label of a verdict. */
export const SECRET_VERDICT_LABEL: Record<string, string> = {
  works: "Still works",
  refused: "Refused",
  unknown: "Could not tell",
};

/** The pill tone of a verdict: a key that still works is the urgent one. */
export const SECRET_VERDICT_TONE: Record<string, "danger" | "neutral" | "warn"> = {
  works: "danger",
  refused: "neutral",
  unknown: "warn",
};

/** issuerForRule is the issuer whose keys a finding rule names, if any. */
export function issuerForRule(state: SecretCheckState | null | undefined, ruleId: string): SecretCheckIssuer | undefined {
  return state?.issuers.find((i) => i.rules.includes(ruleId));
}

/** checkableRule says whether the drawer offers the check for a finding. */
export function checkableRule(state: SecretCheckState | null | undefined, ruleId: string, status: string): boolean {
  return !!state && state.selected && checkableKind(state, ruleId, status);
}

/** checkableKind: the finding is a secret the check knows, whether or not
 *  the check is on here (when it is off, the drawer shows its fix). */
export function checkableKind(state: SecretCheckState | null | undefined, ruleId: string, status: string): boolean {
  return !!state && status === "open" && (!!issuerForRule(state, ruleId) || state.generic_rules.includes(ruleId));
}

/** issuerOf names an issuer row by id. */
export function issuerOf(state: SecretCheckState | null | undefined, id: string): SecretCheckIssuer | undefined {
  return state?.issuers.find((i) => i.id === id);
}

/** acceptNeededIssuer is the issuer a refused check names (409
 *  accept_required): its accept is shown before the check runs. */
export function acceptNeededIssuer(status: number, body: string): string | undefined {
  if (status !== 409) return undefined;
  try {
    const b = JSON.parse(body) as { error?: string; issuer?: string };
    return b.error === "accept_required" && b.issuer ? b.issuer : undefined;
  } catch {
    return undefined;
  }
}
