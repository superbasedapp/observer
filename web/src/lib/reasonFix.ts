// reasonFix: the "every reason links to its fix" shape of the
// Infrastructure security cards and the secret check (docs/app-design-system.md
// "Every reason links to its fix"). The daemon builds each reason from the
// one table in internal/secfix (dashapi.Fix); the page renders it with
// components/security/ReasonFix and never writes a reason of its own.

/** How a reason is fixed (internal/secfix Kind). */
export type SecFixKind =
  | "turn_on"
  | "org_allow"
  | "install_prowler"
  | "install_nuclei"
  | "install_templates"
  | "terminal"
  | "open"
  | "link"
  | "retry"
  | "nobody";

/** One reason a card shows, with what the person presses to fix it. */
export type SecFix = {
  surface: string;
  code: string;
  words: string;
  kind: SecFixKind;
  label?: string;
  component?: string;
  component_name?: string;
  org_name?: string;
  org_settings?: string;
  org_settings_label?: string;
  request_type?: string;
  request_message?: string;
  href?: string;
  command?: string;
  provider?: string;
  profile?: string;
  local_endpoint?: boolean;
  host?: string;
};

/** The answer of POST /api/security/fix/terminal. */
export type FixTerminal = { token: string; label: string; text: string };

/** The managed Prowler install (GET /api/security/cloud/prowler). */
export type ProwlerInstallState = {
  state: "idle" | "running" | "done" | "failed";
  step?: string;
  log?: string[];
  error?: string;
  installed: boolean;
  path?: string;
  version: string;
  python: string;
  accept_text: string;
};

/** terminalRequest is the body of POST /api/security/fix/terminal for a
 *  fix: the server types the command it looks up again from these values,
 *  never text the page sent. */
export function terminalRequest(f: SecFix) {
  return {
    surface: f.surface,
    code: f.code,
    provider: f.provider ?? "",
    profile: f.profile ?? "",
    local_endpoint: f.local_endpoint ?? false,
    host: f.host ?? "",
  };
}

/** commandOf reads the command of a 409 no_terminal answer (the terminal
 *  feature is off or this view cannot open one), so the page can show it to
 *  copy instead. */
export function commandOf(body: string): string | null {
  try {
    const v = JSON.parse(body) as { error?: string; command?: string };
    return v.error === "no_terminal" && typeof v.command === "string" && v.command ? v.command : null;
  } catch {
    return null;
  }
}
