// infrastructureCloud.ts is the Infrastructure security page's Cloud card
// data (security gap closure plan, lane C2): its routes, its types and the
// words a cloud scan's result reads as. Pure: no fetch here.

import type { SecFix } from "./reasonFix";

/** GET /api/security/cloud: registered accounts and the Prowler found. */
export const CLOUD_PATH = "/api/security/cloud";
/** POST: register an account (409 accept_required without the accept). */
export const CLOUD_REGISTER_PATH = "/api/security/cloud/register";
/** POST: withdraw a registration. */
export const CLOUD_REMOVE_PATH = "/api/security/cloud/remove";
/** POST: scan a registered account with the person's own Prowler. */
export const CLOUD_SCAN_PATH = "/api/security/cloud/scan";
/** POST: import Prowler OCSF results from a file on this machine. */
export const CLOUD_IMPORT_PATH = "/api/security/cloud/import";
/** GET: Observer's own Prowler install and its progress. */
export const CLOUD_PROWLER_PATH = "/api/security/cloud/prowler";
/** POST: start that install (409 accept_required without the accept). */
export const CLOUD_PROWLER_INSTALL_PATH = "/api/security/cloud/prowler/install";

export type CloudProvider = {
  id: string;
  name: string;
  account_word: string;
  login: string;
  roles: string;
  needs_profile: boolean;
  /** A profile may be named; without one the command line's active one is used. */
  profile_optional?: boolean;
  /** What the profile is ("profile in your own AWS config", "hcloud context"). */
  profile_word?: string;
  /** "prowler", or "observer": Observer's own read-only checks (no Prowler, no import). */
  engine?: string;
  /** A local stand-in endpoint may be named. */
  stand_in?: boolean;
  /** The provider's command line (aws, az, gcloud, oci, hcloud, scw, ovhcloud) is on this machine. */
  cli_found?: boolean;
};

export type CloudAccount = {
  subject_id: string;
  root_hash: string;
  provider: string;
  account: string;
  profile?: string;
  endpoint?: string;
  label: string;
  accepted_at?: string;
  last_run_at?: string;
};

export type CloudState = {
  compiled: boolean;
  selected: boolean;
  prowler_found: boolean;
  prowler_version?: string;
  prowler_tested: boolean;
  tested_version: string;
  /** The sentence that marks the check as beta: what it was really tested against. */
  beta?: string;
  /** The Prowler in use is Observer's own install. */
  prowler_managed?: boolean;
  providers: CloudProvider[];
  accounts: CloudAccount[];
  /** The card's reasons with their fixes (the component, Prowler, each
   *  provider's command line and sign-in). */
  fixes?: SecFix[];
};

export type CloudScanResult = {
  subject_id: string;
  root_hash: string;
  label: string;
  outcome: string;
  reason?: string;
  reason_text?: string;
  passed: number;
  failed: number;
  muted: number;
  checks: number;
  /** errors Prowler logged; after one, older findings on resources the run
   *  did not return stay open. */
  errors: number;
  not_checked: string[];
  new: number;
  closed: number;
  notes?: string[];
  prowler_error?: string;
  /** The reason with its fix, when the scan did not finish cleanly. */
  fix?: SecFix;
};

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** cloudResultLine is a finished scan or import in words. An account with a
 *  check left unchecked never reads as clean. */
export function cloudResultLine(r: CloudScanResult): string {
  const what = r.label || r.subject_id;
  if (r.outcome === "not_scanned" || r.outcome === "failed") {
    return `${what} was not checked${r.reason_text ? `: ${r.reason_text}` : r.reason ? `: ${r.reason}` : ""}.`;
  }
  const checks = `${plural(r.checks, "check", "checks")} returned a result (${r.passed} passed, ${r.failed} failed)`;
  const closed = r.closed > 0 ? `, ${plural(r.closed, "older finding", "older findings")} closed` : "";
  const fresh = r.new > 0 ? `, ${plural(r.new, "new finding", "new findings")}` : "";
  const errs = r.errors > 0 ? ` Prowler reported ${plural(r.errors, "error", "errors")}, so the account is not checked in full: older findings on resources it did not return stay open.` : "";
  const nc = r.not_checked.length > 0 ? ` ${plural(r.not_checked.length, "check is", "checks are")} not checked.` : r.outcome === "clean" ? " Every check passed." : "";
  return `${what}: ${checks}${fresh}${closed}.${errs}${nc}`;
}

/** prowlerLine says which Prowler the card uses, when it found one (a
 *  missing or untested Prowler is a reason with its fix, st.fixes). */
export function prowlerLine(s: CloudState): string {
  if (!s.prowler_found) return "";
  const where = s.prowler_managed ? "Observer's own install" : "this machine";
  if (!s.prowler_tested) {
    return `Prowler ${s.prowler_version} was found on ${where}, but results from this version were not checked (Observer was checked with ${s.tested_version}), so scans read not checked.`;
  }
  return `Prowler ${s.prowler_version} from ${where} is used.`;
}

/** SIGN_IN_CODES are the reasons the card lists under "Sign in": steps, not
 *  problems. */
export const SIGN_IN_CODES = new Set(["cloud_cli_missing", "cloud_read_key", "cloud_sign_in", "cloud_sign_in_key"]);

/** ACCOUNT_PLACEHOLDER is an example id of each cloud's account. */
export const ACCOUNT_PLACEHOLDER: Record<string, string> = {
  aws: "123456789012",
  azure: "subscription id",
  gcp: "project id",
  oraclecloud: "ocid1.tenancy.oc1..aaaa…",
  hetzner: "project number, from console.hetzner.cloud/projects/<number>",
  scaleway: "project id",
  ovh: "NIC handle, xx12345-ovh",
};
