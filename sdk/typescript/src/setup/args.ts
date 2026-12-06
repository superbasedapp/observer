/**
 * setup's command line (pure). `superbased-sdk setup [flags]`; `npx
 * @superbased/sdk setup` runs it.
 */

import type { DestinationFlag } from "./plan.js";

export interface SetupArgs {
  command: "setup" | "help";
  destination: DestinationFlag;
  /** Set up the key alone (Go and Java projects): no detection, no install, no init line. */
  keyOnly: boolean;
  replace: boolean;
  forget: boolean;
  status: boolean;
  json: boolean;
  /** A team slug the approval page selects first (`target_hint`). */
  team: string;
  /** A self-hosted organization (setup says how to get a key there; ruling R3). */
  orgUrl: string;
  cloudUrl: string;
  nodeUrl: string;
  dir: string;
  install: boolean;
  browser: boolean;
  /** Plan only (v1.49.0, CV2-8): detect, choose, print the install command and the next steps; no key, no enable, no hello. */
  dryRun: boolean;
}

/**
 * setup's error codes (the --json document's error.code; v1.49.0 lane sdk,
 * CV2-8), with their exits: sdk/contract/setup-error-codes.json, the same
 * table the Python setup has. The device sign-in also passes the cloud's or
 * the organization's own code through (DEVICE_CODES); one that names none is
 * `device_flow`.
 */
export const SETUP_ERROR_CODES: Readonly<Record<string, { exit: number; means: string }>> = {
  usage: { exit: 4, means: "an unknown flag, two destination flags, a bad --team, a non-loopback --node-url" },
  self_hosted: { exit: 4, means: "--org-url names a self-hosted organization (use an admin-issued key)" },
  no_supported_language: { exit: 4, means: "no project in this SDK's language here (the message names the other language's command)" },
  package_manager_missing: { exit: 4, means: "the project's package manager is not on PATH" },
  install_failed: { exit: 4, means: "the package manager failed (run the printed command yourself)" },
  cloud_url: { exit: 4, means: "the cloud address is not usable (it must be https)" },
  no_credential_path: { exit: 4, means: "no place for the SDK key file (set SUPERBASED_CREDENTIAL_FILE)" },
  write_failed: { exit: 4, means: "the SDK key file could not be written" },
  bad_server_url: { exit: 4, means: "the cloud named an organization address setup cannot use" },
  bad_gateway_url: { exit: 4, means: "the organization named a gateway address setup cannot use" },
  rate_limited: { exit: 4, means: "the organization is limiting requests (run setup again in a minute)" },
  observer_not_answering: { exit: 4, means: "this computer's Observer did not answer (its AI Apps status)" },
  enable_failed: { exit: 4, means: "turning AI Apps on failed" },
  declined: { exit: 2, means: "a person said no (to turning AI Apps on, or in the browser)" },
  waiting_for_enable: { exit: 2, means: "AI Apps is still off on this computer" },
  local_not_running: { exit: 4, means: "--local, but Observer is not running (start it)" },
  local_no_observer: { exit: 4, means: "--local, but Observer is not installed" },
  observer_not_running: { exit: 4, means: "no destination flag, Observer not running and no terminal to ask" },
  observer_not_running_declined: { exit: 2, means: "no destination flag, Observer not running, and the online dashboard declined" },
  hello_failed: { exit: 4, means: "the hello trace could not be sent" },
  arrival: { exit: 4, means: "the hello trace was refused on arrival (the message says why)" },
  unauthorized: { exit: 3, means: "the organization did not accept the SDK key" },
  plan_refusal: { exit: 3, means: "the plan or the month's allowance refused the traces" },
  expired: { exit: 2, means: "the sign-in request expired before it was approved" },
  device_flow: { exit: 4, means: "the device sign-in failed without a code of its own" },
  interrupted: { exit: 2, means: "stopped (Ctrl-C)" },
  unexpected: { exit: 1, means: "anything else (the message says what)" },
};

/** Codes the device sign-in passes through from the cloud or the organization. */
export const DEVICE_CODES: readonly string[] = [
  "plan_required",
  "not_a_member",
  "member_inactive",
  "wrong_org",
  "key_grant_not_accepted",
  "not_supported",
  "key_grant_used",
  "invalid_purpose",
  "rate_limited",
  "declined",
  "expired",
  "not_found",
  "unauthorized",
];

export const USAGE = `Usage: npx @superbased/sdk setup [options]

Adds superbased tracing to the app in this folder: installs the SDK and the
instrumentation for the model libraries it uses, sets up where traces go,
sends one hello trace and prints its link, then the one line to add.

  --online        your online dashboard (a browser approval; the key is kept
                  in a file only your user account can read, never printed)
  --local         this computer's Observer (asks before turning AI Apps on)
  --both          both
  --key-only      set up the key alone (for Go and Java apps): no install,
                  no init line
  --replace       with --online: a new key in place of the one kept here;
                  the old key is REVOKED once the new one is made
  --dry-run       plan only: detect, choose where traces go, print the
                  install command and the next steps; no key, no change to
                  this computer, no hello trace
  --status        say what is set up (never the key)
  --forget        revoke the key kept here and remove its file
  --json          one JSON document on stdout, for agents (below)
  --team <slug>   preselect a team dashboard on the approval page
  --no-install    print the install command instead of running it
  --no-browser    print the approval link without opening a browser
  --dir <path>    the app's folder (default: this one)

Output: without --json, lines for people go to stdout and warnings to
stderr. With --json, stdout carries exactly one JSON document,
{api_version, command, ok, exit, phases[], result, error}, and every line
for people goes to stderr. phases[] lists what ran in order (detect,
destination, install, enable, approve, credential, hello, next, done or
error); error is {code, message, exit} or null.

Error codes (error.code):
${Object.entries(SETUP_ERROR_CODES)
  .map(([c, v]) => `  ${c.padEnd(24)}${v.exit}  ${v.means}`)
  .join("\n")}
  and from the device sign-in: ${DEVICE_CODES.join(", ")}

Exit codes: 0 done (the trace arrived; --dry-run: planned); 2 waiting for a
person (approval expired, declined, or a step only they can take); 3 refused
(the plan or the organization); 4 environment or usage (no supported
project, an install failed, an unknown flag); 5 sent, not seen within 60 s
(the link is still printed); 1 an unexpected error.

The other verbs (whoami, doctor, traces, admit, cost, budget, prompts):
npx @superbased/sdk --help`;

/** Parse argv (without node and the script). Throws a TypeError naming a bad argument. */
export function parseArgs(argv: readonly string[], env: Record<string, string | undefined> = {}): SetupArgs {
  const out: SetupArgs = {
    command: "setup",
    destination: "",
    keyOnly: false,
    replace: false,
    forget: false,
    status: false,
    json: false,
    team: "",
    orgUrl: "",
    cloudUrl: (env.SUPERBASED_CLOUD_URL ?? "").trim(),
    nodeUrl: (env.SUPERBASED_NODE_URL ?? "").trim(),
    dir: "",
    install: true,
    browser: true,
    dryRun: false,
  };
  const args = [...argv];
  if (args[0] === "setup") args.shift();
  else if (!args.length || args[0] === "help" || args[0] === "--help" || args[0] === "-h") return { ...out, command: "help" };
  else throw new TypeError(`unknown command ${JSON.stringify(args[0])}; the command is: setup`);
  const value = (flag: string): string => {
    const v = args.shift();
    if (v === undefined || v.startsWith("--")) throw new TypeError(`${flag} needs a value`);
    return v;
  };
  while (args.length) {
    const raw = args.shift()!;
    const eq = raw.startsWith("--") ? raw.indexOf("=") : -1;
    const a = eq > 0 ? raw.slice(0, eq) : raw;
    if (eq > 0) args.unshift(raw.slice(eq + 1));
    switch (a) {
      case "--local":
      case "--online":
      case "--both": {
        const d = a.slice(2) as DestinationFlag;
        if (out.destination && out.destination !== d) throw new TypeError("choose one of --local, --online and --both");
        out.destination = d;
        break;
      }
      case "--key-only":
        out.keyOnly = true;
        break;
      case "--replace":
        out.replace = true;
        break;
      case "--forget":
        out.forget = true;
        break;
      case "--status":
        out.status = true;
        break;
      case "--json":
        out.json = true;
        break;
      case "--no-install":
        out.install = false;
        break;
      case "--no-browser":
        out.browser = false;
        break;
      case "--dry-run":
        out.dryRun = true;
        break;
      case "--team":
        out.team = value(a).trim().toLowerCase();
        if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(out.team)) throw new TypeError("--team takes a team's slug (letters, digits, dashes)");
        break;
      case "--org-url":
        out.orgUrl = value(a).trim();
        break;
      case "--cloud-url":
        out.cloudUrl = value(a).trim();
        break;
      case "--node-url":
        out.nodeUrl = value(a).trim();
        break;
      case "--dir":
        out.dir = value(a);
        break;
      case "--help":
      case "-h":
        return { ...out, command: "help" };
      default:
        throw new TypeError(`unknown option ${JSON.stringify(a)}`);
    }
  }
  if (out.replace && out.destination === "local") throw new TypeError("--replace goes with --online (or --both)");
  if (out.forget && out.status) throw new TypeError("choose one of --forget and --status");
  if (out.dryRun && (out.forget || out.status)) throw new TypeError("--dry-run goes with a setup run, not --forget or --status");
  return out;
}
