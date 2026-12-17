// osvScannerInstall is the pure half of osv-scanner's guided install (v1.49.2: D-766 lifted by the operator): the pinned release
// Observer downloads on a person's accept, checked against its sha256 and put where the dependency scan and the box assessment find it.
// The Scanners card's osv-scanner row and the box assessment dialog both read the one route. Pure: no fetch, no React. Copy rule: no em
// dashes. While the install downloads, `download` says how many megabytes arrived; a POST {cancel: true} to the same route
// stops it and the copy installed before, if any, stays as it was.

import type { DownloadProgress } from "./downloadProgress.ts";

/** The route: GET the state and a confirm token, POST {sha256} to start the pinned download. */
export const OSV_SCANNER_ROUTE = "/api/security/scanners/osv-scanner";

/** GET /api/security/scanners/osv-scanner `status` (dashapi.OSVScannerStatus). */
export type OSVScannerStatus = {
  version: string;
  asset?: string;
  url?: string;
  sha256?: string;
  bytes?: number;
  about?: string;
  installed: boolean;
  unverified?: boolean;
  elsewhere?: string;
  path?: string;
  installing: boolean;
  last_error?: string;
  blocked?: string;
  /** The blocked reason's code (lib/codeSecurityFixes family engine). */
  blocked_code?: string;
  consent_text?: string;
  /** The install's download; absent before the first one. */
  download?: DownloadProgress;
};

/** The route's answer. */
export type OSVScannerResponse = { status: OSVScannerStatus; confirm_token?: string };

/** Where the install stands: an install is going, the pinned build is installed, none may happen here, or the person can accept one. */
export type OSVScannerStage = "installing" | "installed" | "blocked" | "ready";

/** osvScannerStage reads the status. */
export function osvScannerStage(st: OSVScannerStatus): OSVScannerStage {
  if (st.installing) return "installing";
  if (st.installed) return "installed";
  if (st.blocked || !st.sha256) return "blocked";
  return "ready";
}

/** osvScannerLine is the one line about the install. */
export function osvScannerLine(st: OSVScannerStatus): string {
  switch (osvScannerStage(st)) {
    case "installing":
      return `Installing osv-scanner ${st.version}: the pinned release is downloaded, then checked before it is used.`;
    case "installed":
      return `osv-scanner ${st.version} is installed (the pinned release${st.path ? `, at ${st.path}` : ""}).`;
    case "blocked":
      return st.blocked || "osv-scanner has no pinned download for this machine.";
    default: {
      const size = st.about ? `: ${st.about} download` : "";
      const again = st.unverified ? " The copy Observer installed does not match the pin, so it is replaced." : "";
      const other = st.elsewhere ? ` osv-scanner at ${st.elsewhere} is not the pinned release; the pinned one is used before it once installed.` : "";
      return `osv-scanner ${st.version}, pinned ${st.asset ?? "release"}${size}.${again}${other}`;
    }
  }
}
