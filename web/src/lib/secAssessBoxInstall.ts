// secAssessBoxInstall is the pure half of the box assessment dialog's guided installs: a step whose program is missing names the
// install that would put it on this machine (the plan's step `install`), and the dialog offers it beside the step, with "Install all
// missing" above the list. Opengrep, Trivy and osv-scanner use the Scanners tab's own install routes (no second installer); nuclei, the
// app scan's program, has its own route, the pinned download. osv-scanner's is the pinned linux amd64 release, the one build a box runs
// (D-766 lifted for v1.49.2).
//
// Every install is the person's accept of a pin they saw, one confirm-token POST per program, and the routes are owner-local and
// denied to an agent (R-165). On a machine an organization manages the org mirror rule decides: the route's own reason is shown,
// never a button that cannot work. Pure: no fetch, no React. Copy rule: no em dashes.

import { IAC_INSTALL_ROUTE, iacEngineName, iacMB, iacStage, type IaCEngineRow, type IaCInstallResponse } from "./codeSecurityIac.ts";
import { OPENGREP_ROUTE, mb, opengrepStage, type OpengrepResponse } from "./opengrepCard.ts";
import type { BoxStepRow } from "./secAssessBox.ts";
import { OSV_SCANNER_ROUTE, osvScannerLine, osvScannerStage, type OSVScannerResponse } from "./osvScannerInstall.ts";

/** The nuclei route: GET the state and a confirm token, POST {sha256} to start the pinned download. */
export const BOX_NUCLEI_ROUTE = "/api/security/dast/nuclei";

/** GET /api/security/dast/nuclei `status` (dashapi.BoxNucleiStatus). */
export type BoxNucleiStatus = {
  version: string;
  url: string;
  sha256: string;
  bytes: number;
  installed: boolean;
  unverified?: boolean;
  installing: boolean;
  last_error?: string;
  blocked?: string;
  consent_text: string;
};

/** The nuclei route's answer. */
export type BoxNucleiResponse = { status: BoxNucleiStatus; confirm_token?: string };

/** The installs a step can name. */
export type BoxInstallId = "opengrep" | "trivy" | "nuclei" | "osv-scanner";

/** The installs the dialog can run itself, in the order "Install all missing" runs them. */
export const BOX_ONE_CLICK: readonly BoxInstallId[] = ["opengrep", "trivy", "osv-scanner", "nuclei"];

/** The program each install puts on this machine, as a sentence names it. */
const INSTALL_NAMES: Readonly<Record<BoxInstallId, string>> = {
  opengrep: "Opengrep",
  trivy: iacEngineName("trivy"),
  nuclei: "nuclei",
  "osv-scanner": "osv-scanner",
};

/** boxInstallName is the program's name in a sentence. */
export function boxInstallName(id: BoxInstallId): string {
  return INSTALL_NAMES[id];
}

/** boxInstallsNeeded are the installs the chosen steps that will not run name, once each, in the one-click order. */
export function boxInstallsNeeded(steps: readonly BoxStepRow[] | undefined, chosen: readonly string[]): BoxInstallId[] {
  const want = new Set<string>();
  for (const s of steps ?? []) {
    if (s.install && chosen.includes(s.id) && !s.runs) want.add(s.install);
  }
  return BOX_ONE_CLICK.filter((id) => want.has(id));
}

/** What the dialog can do about one missing program. */
export type BoxInstallOffer = {
  id: BoxInstallId;
  /** ready: a button that downloads after the accept; mirror: a button that installs from the organization's mirror; running: an install is going; done: installed; blocked: no install may happen here (the words say why); unknown: the state is not read yet. */
  state: "ready" | "mirror" | "running" | "done" | "blocked" | "unknown";
  /** One line about it. */
  line: string;
  /** The pin the accept sends ("" when none), and what the consent dialog shows. */
  pin: string;
  consent: string;
  /** The last install's error, when it failed. */
  error?: string;
};

/** opengrepOffer reads the code rules' route. */
export function opengrepOffer(r: OpengrepResponse | null | undefined): BoxInstallOffer {
  const st = r?.status;
  const base = { id: "opengrep" as const, pin: st?.sha256 ?? "", consent: st?.consent_text ?? "", error: st?.last_error || undefined };
  if (!st) return { ...base, state: "unknown", line: "Reading Opengrep's install state." };
  if (!st.selected) return { ...base, state: "blocked", line: "Opengrep's component is not selected on this machine. Turn on Code rules in the Scanners tab first." };
  switch (opengrepStage(st)) {
    case "installing":
      return { ...base, state: "running", line: "Installing Opengrep: downloading and checking the pinned release." };
    case "installed":
      return { ...base, state: "done", line: "Opengrep is installed." };
    case "blocked":
      return { ...base, state: "blocked", line: st.blocked_text || `Opengrep cannot be installed here (${st.blocked}).` };
    case "managed":
      return { ...base, state: "mirror", line: `Opengrep ${st.version ?? ""} from your organization's mirror.`.replace("  ", " ") };
    default:
      return { ...base, state: "ready", line: `Opengrep ${st.version ?? ""}: ${mb(st.download_bytes)} download.`.replace("  ", " ") };
  }
}

/** trivyOffer reads the IaC engines' route. */
export function trivyOffer(r: IaCInstallResponse | null | undefined): BoxInstallOffer {
  const e: IaCEngineRow | undefined = (r?.engines ?? []).find((x) => x.driver === "trivy");
  const base = { id: "trivy" as const, pin: e?.install_pin ?? "", consent: e?.install_consent ?? "" };
  if (!r) return { ...base, state: "unknown", line: "Reading Trivy's install state." };
  if (!e || !e.compiled) return { ...base, state: "blocked", line: "Trivy is not part of this build." };
  if (!e.selected) return { ...base, state: "blocked", line: "Trivy's component is not selected on this machine. Turn it on in the Scanners tab first." };
  switch (iacStage(e)) {
    case "installed":
      return { ...base, state: "done", line: "Trivy is installed." };
    case "blocked":
      return { ...base, state: "blocked", line: `Trivy cannot be installed here: ${e.install_blocked}.` };
    case "waiting":
      return { ...base, state: "ready", line: `Trivy, pinned release: ${iacMB(e.install_bytes)} download.` };
    default:
      return { ...base, state: "blocked", line: e.note || "Trivy has no guided install on this machine." };
  }
}

/** nucleiOffer reads the nuclei route. */
export function nucleiOffer(r: BoxNucleiResponse | null | undefined): BoxInstallOffer {
  const st = r?.status;
  const base = { id: "nuclei" as const, pin: st?.sha256 ?? "", consent: st?.consent_text ?? "", error: st?.last_error || undefined };
  if (!st) return { ...base, state: "unknown", line: "Reading nuclei's install state." };
  if (st.installing) return { ...base, state: "running", line: `Installing nuclei ${st.version}: downloading and checking the pinned release.` };
  if (st.installed) return { ...base, state: "done", line: `nuclei ${st.version} is installed.` };
  if (st.blocked) return { ...base, state: "blocked", line: st.blocked };
  const again = st.unverified ? " The copy on this machine does not match the pin, so it is replaced." : "";
  return { ...base, state: "ready", line: `nuclei ${st.version}, pinned linux amd64 release: ${mb(st.bytes)} download.${again}` };
}

/** osvOffer reads osv-scanner's route (the Scanners tab's install). */
export function osvOffer(r: OSVScannerResponse | null | undefined): BoxInstallOffer {
  const st = r?.status;
  const base = { id: "osv-scanner" as const, pin: st?.sha256 ?? "", consent: st?.consent_text ?? "", error: st?.last_error || undefined };
  if (!st) return { ...base, state: "unknown", line: "Reading osv-scanner's install state." };
  const stage = osvScannerStage(st);
  const state = stage === "installing" ? "running" : stage === "installed" ? "done" : stage;
  return { ...base, state, line: osvScannerLine(st) };
}

/** boxCanInstall says the dialog shows a button for the offer. */
export function boxCanInstall(o: BoxInstallOffer): boolean {
  return o.state === "ready" || o.state === "mirror";
}

/** boxInstallAllLabel is the button above the steps, or "" when fewer than two programs can be installed from the dialog. */
export function boxInstallAllLabel(offers: readonly BoxInstallOffer[]): string {
  const n = offers.filter(boxCanInstall).length;
  return n >= 2 ? `Install all missing (${n})` : "";
}

/** boxInstallBody is the POST body of one install for the pin the dialog showed, or null when there is nothing to accept. */
export function boxInstallBody(o: BoxInstallOffer): Record<string, unknown> | null {
  if (!boxCanInstall(o)) return null;
  switch (o.id) {
    case "opengrep":
      return { install: true, sha256: o.pin };
    case "trivy":
      return o.pin ? { engine: "trivy", sha256: o.pin } : null;
    case "nuclei":
    case "osv-scanner":
      return o.pin ? { sha256: o.pin } : null;
    default:
      return null;
  }
}

/** The route each one-click install posts to. */
export const BOX_INSTALL_ROUTES: Readonly<Record<BoxInstallId, string>> = {
  opengrep: OPENGREP_ROUTE,
  trivy: IAC_INSTALL_ROUTE,
  nuclei: BOX_NUCLEI_ROUTE,
  "osv-scanner": OSV_SCANNER_ROUTE,
};
