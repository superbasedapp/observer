// securityTwins.ts - the web twins of the code security CLI verbs that had no
// dashboard route (T18.3, Rahul 2026-12-07: "anything that we do on console,
// we should also be able to do via the web UI"). Each route runs the same
// function its verb runs (cmd/observer cliparity_routes_security*.go). All
// are owner-local; a write carries the confirm token (postTwin). The verbs
// that run for minutes (the database refreshes and imports, the rule pack
// refresh, the SBOM scan) answer 202 with a job the page polls; its output is
// what the verb prints on a terminal.

import { ApiError, fetchJSON } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";

// ---- routes (spelled out: the parity test scans for these literals) ----

/** GET ?framework: `observer security report`. */
export const SECURITY_REPORT_PATH = "/api/security/report";
/** GET ?format=sarif&status&project: `observer security export --format sarif`. */
export const SECURITY_EXPORT_PATH = "/api/security/export";
/** GET ?finding&why&duration: the request `observer security exception request` sends. */
export const EXCEPTION_REQUEST_DRAFT_PATH = "/api/security/exceptions/request-draft";
/** POST {request}: the Requests page's send (the org client the verb uses). */
export const REQUESTS_PATH = "/api/requests";
/** POST {dir, format, commit, range, notes}: `observer security provenance export`. */
export const PROVENANCE_EXPORT_PATH = "/api/security/provenance/export";
/** GET ?id | ?kind: the poll of the long verbs below. */
export const SECURITY_JOBS_PATH = "/api/security/cli-jobs";

/** GET ?command&dir&online=1: `observer security deps check [--online] <command>`. */
export const DEPS_CHECK_PATH = "/api/security/deps/check";
/** POST {dir}: `observer security deps import <dir>`. */
export const DEPS_IMPORT_PATH = "/api/security/deps/import";
/** GET ?project: `observer security licenses --project P`. */
export const LICENSES_PATH = "/api/security/licenses";
/** POST {project}: `observer security licenses --project P --record`. */
export const LICENSES_RECORD_PATH = "/api/security/licenses/record";
/** POST {file, project} (a job): `observer security sbom scan <file>`. */
export const SBOM_SCAN_PATH = "/api/security/sbom/scan";
/** POST {} (a job): `observer security scan db refresh`. */
export const SCAN_DB_REFRESH_PATH = "/api/security/scanners/db/refresh";
/** POST {dir} (a job): `observer security scan db import DIR`. */
export const SCAN_DB_IMPORT_PATH = "/api/security/scanners/db/import";
/** POST {} (a job): `observer security scan trivy-db refresh`. */
export const TRIVY_DB_REFRESH_PATH = "/api/security/scanners/trivydb/refresh";

/** GET: `observer security code rules list`. */
export const CODE_RULES_PATH = "/api/security/code/rules";
/** POST {dir}: `observer security code rules import DIR`. */
export const CODE_RULES_IMPORT_PATH = "/api/security/code/rules/import";
/** POST {} (a job): `observer security code refresh`. */
export const CODE_REFRESH_PATH = "/api/security/code/refresh";

// ---- shapes ----

export type SecurityJob = {
  id: string;
  kind: string;
  status: "running" | "done" | "failed" | string;
  output: string;
  error?: string;
  started_at: string;
  ended_at?: string;
};

export type FrameworkGroup = { what: string; built?: string[] | null; selected?: string[] | null };
export type FrameworkRow = {
  framework: string;
  id: string;
  status: string;
  scope: string;
  groups?: FrameworkGroup[] | null;
};
export type FrameworkReport = { rows: FrameworkRow[]; scope: string; frameworks: string[] };

/** One known vulnerability of the exact version (local database, display only). */
export type DepsVuln = { id: string; severity?: string; summary?: string; fixed_in?: string };

/** The version's vulnerability list and the one sentence about it. */
export type DepsVulns = {
  status: "listed" | "none" | "no_version" | "no_database" | "not_available" | "failed" | string;
  text: string;
  next?: string;
  list?: DepsVuln[];
};

export type DepsCheckRow = {
  ecosystem: string;
  name: string;
  version?: string;
  verdict: string;
  reason: string;
  // text: the plain sentence (secfeed.CheckSentence, the CLI prints it too);
  // next: what completes an incomplete check (check_online, turn_on_online,
  // pick_folder, set_up, private_names).
  text: string;
  next?: string;
  // provenance / provenance_text: the last online check's build-provenance
  // state for that version (lane S8), and the one sentence the CLI prints too.
  provenance?: string;
  provenance_text?: string;
  vulns?: DepsVulns;
};

export type DepsCheckReport = {
  no_install: boolean;
  checks: DepsCheckRow[];
  custom_registry: boolean;
  // online: online checks are on (the daemon answers); asked: this run asked.
  online?: boolean;
  asked?: boolean;
};

export type LicenceRow = {
  ecosystem: string;
  name: string;
  version: string;
  license: string;
  class: string;
  path: string;
  policy_rule?: string;
};
export type LicencesReport = {
  root: string;
  packages: LicenceRow[];
  classes: Record<string, number>;
  files_read: number;
  capped: boolean;
  policy_active: boolean;
  recorded: boolean;
};

export type CodeRuleRow = {
  id: string;
  severity: string;
  cwe: string;
  languages: string[] | null;
  category: string;
  precision: string;
  // The rule's own-sample check in words: it can fire, not how precise it is.
  samples: string;
  may_block: boolean;
};
export type CodeRulesList = { id: string; version: string; source: string; licence: string; note?: string; rules: CodeRuleRow[] };
export type CodeRulesImported = {
  installed_id: string;
  installed_version: string;
  digest: string;
  in_use_id: string;
  in_use_version: string;
  in_use_source: string;
  note?: string;
};

export type ProvenanceExportReply = { root: string; format: string; output: string; log: string };

// ---- helpers ----

/** twinError reads a route's {"error": ...} reply, else the error's text. */
export function twinError(e: unknown): string {
  if (e instanceof ApiError) {
    try {
      const body = JSON.parse(e.body) as { error?: string; message?: string };
      if (body.error || body.message) return body.message || body.error || "";
    } catch {
      // not JSON: fall through
    }
    return e.body.trim() || `HTTP ${e.status}`;
  }
  return e instanceof Error ? e.message : String(e);
}

/** startJob posts a long verb's route and returns its job. */
export function startJob(path: string, body: unknown): Promise<SecurityJob> {
  return postTwin<SecurityJob>(path, body);
}

/** pollJob reads one job. */
export function pollJob(id: string): Promise<SecurityJob> {
  return fetchJSON<SecurityJob>(SECURITY_JOBS_PATH, { id });
}

/** saveText offers text as a file download. */
export function saveText(text: string, name: string, type = "application/json") {
  const href = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = href;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(href), 0);
}

/** isAbsPath accepts a POSIX or a Windows absolute path (the server checks it too). */
export function isAbsPath(p: string): boolean {
  const s = p.trim();
  return s.startsWith("/") || /^[A-Za-z]:[\\/]/.test(s) || s.startsWith("\\\\");
}
