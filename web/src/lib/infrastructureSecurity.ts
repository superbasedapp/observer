// infrastructureSecurity.ts is the Infrastructure security page's data
// (security gap closure plan, lanes T0 and C1): the subjects route, the
// Hosts card's routes, and the words a host scan's result reads as. Pure:
// no fetch here (the page reads through useApi and fetchJSON).

/** GET /api/security/subjects: the kinds table and the scanned subjects. */
import type { SecFix } from "./reasonFix";

export const SUBJECTS_PATH = "/api/security/subjects";
/** GET /api/security/hosts: the Hosts card's state. */
export const HOSTS_PATH = "/api/security/hosts";
/** POST /api/security/hosts/scan: one scan a person started. */
export const HOST_SCAN_PATH = "/api/security/hosts/scan";

/** One kind of subject (internal/secsubject's kinds table). */
export type SubjectKindInfo = { kind: string; noun: string; page: string; available: boolean };

export type SubjectRun = { driver: string; outcome: string; reason?: string; findings: number; started_at: string };

/** One scanned subject. */
export type Subject = {
  root_hash: string;
  kind: string;
  noun: string;
  label: string;
  how?: string;
  target?: string;
  open: number;
  last_run_at?: string;
  runs: SubjectRun[];
};

export type SubjectsResponse = { kinds: SubjectKindInfo[]; subjects: Subject[] };

/** The Hosts card's state. */
export type HostState = {
  selected: boolean;
  compiled: boolean;
  distributions: string[];
  folder_command: string;
  /** The card's reasons with their fixes (the components it needs, the ssh
   *  command). */
  fixes?: SecFix[];
};

/** A finished host scan. */
export type HostScanResult = {
  root_hash: string;
  label: string;
  release?: string;
  kernel?: string;
  outcome: string;
  reason?: string;
  reason_text?: string;
  /** What can fix the reason, in words; download_again: that action is
   *  downloading the release database again. */
  action?: string;
  download_again?: boolean;
  findings: number;
  new: number;
  closed: number;
  /** findings split: those with a fixed version to move to, and those no
   *  advisory names one for yet. */
  fix_now?: number;
  no_fix?: number;
  notes?: string[];
  /** The release database the host needed, when it is why the host was not scanned. */
  database?: HostDatabase;
  /** The reason with its fix, when the host was not scanned in full. */
  fix?: SecFix;
};

/** HostDatabase is a missing release database (dashapi.HostDatabase). `accept`
 *  is set when the person's one accept of the OS release databases, on Code
 *  security, Scanners, downloads it; the page links there and never accepts. */
export type HostDatabase = {
  release: string;
  file: string;
  source: string;
  help: string;
  accept?: boolean;
};


const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** hostResultLine is a finished scan in words. A host that was not scanned
 *  never reads as clean; one that was partly checked says so and why. */
export function hostResultLine(r: HostScanResult): string {
  const what = r.release ? `${r.label} (${r.release})` : r.label;
  const why = r.reason_text || r.reason || "";
  if (r.outcome !== "clean" && r.outcome !== "findings") {
    if (r.outcome === "unknown" && r.findings === 0) {
      return `${what}: no finding, but only partly checked${why ? `: ${why}` : ""}.`;
    }
    if (r.outcome !== "unknown") return `${what} was not scanned${why ? `: ${why}` : ""}.`;
  }
  const found = r.findings === 0 ? "no finding" : `${plural(r.findings, "finding", "findings")} (${r.new} new)`;
  const fixes = r.no_fix ? `: ${r.fix_now ?? 0} you can fix now, ${r.no_fix} with no fix yet` : "";
  const closed = r.closed > 0 ? `, ${plural(r.closed, "older finding", "older findings")} closed` : "";
  const partly = r.reason ? ` Partly checked${why ? `: ${why}` : ""}.` : "";
  const notes = r.notes && r.notes.length > 0 ? ` ${r.notes.join(" ")}` : "";
  return `${what}: ${found}${fixes}${closed}.${partly}${notes}`;
}

/** subjectHowLine says how a host was reached, so it can be scanned again. */
export function subjectHowLine(s: Pick<Subject, "how" | "target">): string {
  switch (s.how) {
    case "local":
      return "This machine";
    case "ssh":
      return `SSH: ${s.target ?? ""}`;
    case "folder":
      return `Folder: ${s.target ?? ""}`;
    case "path":
      return s.target ?? "";
    default:
      return "";
  }
}
