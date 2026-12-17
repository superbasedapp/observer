// codeSecurityFixes: every reason a Code security line gives for "not
// scanned", "off", "unavailable", "not installed" or "blocked", and what the
// reader can do about it, in one table (docs/app-design-system.md "Every
// reason links to its fix"). Who can fix it decides the form:
//
//   you     the reader: a link to the exact place, a button, or a terminal
//           with the command typed in
//   org     the organization: name the place on its dashboard and offer
//           "Ask organization" with the request written in
//   nobody  nothing in Observer can change it: the words say so plainly
//
// A row's words replace a raw code; `{subject}` is filled with the engine,
// tool or language the line is about. The Go test
// TestEveryCodeSecurityReasonHasAFix (cmd/observer) reads the rows between
// the markers below and fails when a reason the daemon can send has no row,
// or a row of `you` or `org` has no action.
//
// Pure (no React): components/security/FixActions.tsx renders a row.

import type { OrgPlace, Place } from "@/lib/settingsPlaces";

/** One thing the reader can do. */
export type FixAction =
  /** An in-app page or a section of one (GatedLink). */
  | { kind: "link"; to: string; label: string }
  /** A local Settings place from lib/settingsPlaces. */
  | { kind: "place"; place: Place; label?: string }
  /** One setting, opened at its own row (Settings ?key=). */
  | { kind: "setting"; section: string; key: string; label: string }
  /** A place on the organization's dashboard (new tab). */
  | { kind: "org"; place: OrgPlace }
  /** "Ask organization": a request with this message written in, sent only when the reader presses Send. */
  | { kind: "ask"; note: string }
  /** The vendor's own page (new tab). */
  | { kind: "vendor"; href: string; label: string }
  /** A New Terminal with this command typed in (not run); "" opens it with nothing typed. Opened in the line's folder when it has one. */
  | { kind: "terminal"; command: string; label: string }
  /** A command to copy and run elsewhere, shown as well ({subject} filled in). */
  | { kind: "copy"; command: string; label: string }
  /** A button that makes the fix in place (components/security/InlineFixes). */
  | { kind: "button"; button: "sandbox_on" | "codeintel_on" | "judge_model" }
  /** The install page of the tool named by the line's subject (TOOL_INSTALL). */
  | { kind: "tool_install" }
  /** The page's Scan dialog (lib/scanOpener), for a line that says scan again. */
  | { kind: "scan_again" }
  /** The dashboard's own Restart control (lib/restartControl requestRestart). */
  | { kind: "restart" }
  /** A plain shell opened in the line's project folder, with the fix for the
   *  line's file typed in when one is known (projectFixCommand). Shown only
   *  where the line knows its project folder. */
  | { kind: "project_terminal"; fix: "lockfile" | "sha_comment" };

/** A reason's fix: who can make it, its plain words and the actions. */
export type FixRow = { who: "you" | "org" | "nobody"; words: string; actions: FixAction[] };

const SCANNERS = "/code-security?tab=scanners";
const SETUP: FixAction = { kind: "link", to: `${SCANNERS}#cs-scanners-setup`, label: "Set up scanning" };
const SWITCHES: FixAction = { kind: "link", to: `${SCANNERS}#cs-scanners-switches`, label: "Scanner switches" };
const PACKAGES: FixAction = { kind: "link", to: `${SCANNERS}#cs-scanners-packages`, label: "Package scanners" };
const DATABASES: FixAction = { kind: "link", to: `${SCANNERS}#cs-scanners-databases`, label: "Vulnerability databases" };
const COVERAGE: FixAction = { kind: "link", to: "/code-security?tab=coverage", label: "See coverage" };
const COMPONENTS: FixAction = { kind: "place", place: "components" };
const SANDBOX: FixAction = { kind: "place", place: "terminal_sandbox" };
const CODEINTEL: FixAction = { kind: "place", place: "intelligence_settings", label: "Settings > Intelligence > Code intelligence" };
const LOOKUP: FixAction = { kind: "link", to: "/privacy", label: "Privacy > Package lookup" };
const RELAY: FixAction = { kind: "org", place: "org_security_relay" };
const GO_DL: FixAction = { kind: "vendor", href: "https://go.dev/doc/install", label: "Install Go (go.dev)" };
const SCAN_AGAIN: FixAction = { kind: "scan_again" };
const RESTART: FixAction = { kind: "restart" };
const UPDATES: FixAction = { kind: "link", to: "/settings?section=health", label: "Settings > Health > Updates" };
const LOCK_TERMINAL: FixAction = { kind: "project_terminal", fix: "lockfile" };
const REACH_GO = (key: string, label: string): FixAction => ({ kind: "setting", section: "guard", key: `security.reach.go.${key}`, label });
const SANDBOX_HOSTS: FixAction = { kind: "link", to: "/terminals?tab=settings#sandbox-egress-hosts", label: "Sandbox host list" };
const BWRAP_APT: FixAction = {
  kind: "terminal",
  command: "sudo apt-get install -y bubblewrap",
  label: "Open a terminal with the install command typed in (Debian, Ubuntu)",
};

/** TOOL_INSTALL is each package manager's own install page (the "tool_install"
 *  action), one row for every tool internal/secupgrade.Tools() names (the Go
 *  test TestEveryCodeSecurityReasonHasAFix checks it). */
export const TOOL_INSTALL: Readonly<Record<string, { href: string; label: string }>> = {
  npm: { href: "https://nodejs.org/en/download", label: "Install Node.js and npm (nodejs.org)" },
  go: { href: "https://go.dev/doc/install", label: "Install Go (go.dev)" },
  pip: { href: "https://pip.pypa.io/en/stable/installation/", label: "Install pip (pypa.io)" },
  uv: { href: "https://docs.astral.sh/uv/getting-started/installation/", label: "Install uv (astral.sh)" },
  poetry: { href: "https://python-poetry.org/docs/#installation", label: "Install Poetry (python-poetry.org)" },
  python3: { href: "https://www.python.org/downloads/", label: "Install Python 3 (python.org)" },
  gh: { href: "https://cli.github.com/", label: "Install the GitHub command line (cli.github.com)" },
};

// LOCKFILE_COMMANDS is the command that writes each manifest's lockfile
// (the manifests internal/secscan/depscan reports "no lockfile" for), typed
// into a terminal in the project, never run: the reader presses Enter.
const LOCKFILE_COMMANDS: Readonly<Record<string, string>> = {
  "package.json": "npm install --package-lock-only",
  "pyproject.toml": "uv lock",
  "Cargo.toml": "cargo generate-lockfile",
  Gemfile: "bundle lock",
  "gems.rb": "bundle lock",
  "composer.json": "composer update --no-install",
  "build.gradle": "./gradlew --write-verification-metadata sha256 help",
  "build.gradle.kts": "./gradlew --write-verification-metadata sha256 help",
};

// The commands that differ in PowerShell, the plain shell a dashboard
// terminal starts on a native Windows daemon: npm.cmd, because PowerShell
// prefers npm.ps1, which the default execution policy refuses (the
// precedent of lib/npmCommand.ts), and the Gradle wrapper's batch file.
const LOCKFILE_COMMANDS_PS: Readonly<Record<string, string>> = {
  "package.json": "npm.cmd install --package-lock-only",
  "build.gradle": ".\\gradlew.bat --write-verification-metadata sha256 help",
  "build.gradle.kts": ".\\gradlew.bat --write-verification-metadata sha256 help",
};

/** posixQuote is p for a POSIX shell: bare when it is plain, otherwise in
 *  single quotes with each single quote written as '\''. */
function posixQuote(p: string): string {
  return /^[\w./-]+$/.test(p) ? p : `'${p.split("'").join("'\\''")}'`;
}

/** psQuote is p in single quotes for PowerShell. PowerShell also ends a
 *  single-quoted string at the typographic quotes U+2018 to U+201B, so each
 *  of those is doubled too, as an ASCII one is; nothing else is special
 *  inside single quotes ($ and the backtick are plain there). */
function psQuote(p: string): string {
  return `'${p.replace(/['‘’‚‛]/g, "$&$&")}'`;
}

/** projectFixCommand is the command a project_terminal action types in for
 *  one file, for the shell a dashboard terminal starts on the daemon's
 *  operating system `os` (Go's GOOS, lib/keyPlatform useHostOS): PowerShell
 *  on windows, a POSIX shell elsewhere. It is "" when none is known (the
 *  terminal opens in the project with nothing typed in), and while the
 *  daemon's operating system is not known yet. A requirements file with
 *  unpinned versions is pinned in place by uv; a workflow pinned by SHA
 *  lists the lines that need a version comment. */
export function projectFixCommand(fix: "lockfile" | "sha_comment", file: string | undefined, os: string | null | undefined): string {
  // A control character in a file name could press Enter in the terminal the
  // command is typed into; such a file gets no typed command.
  // eslint-disable-next-line no-control-regex
  if (!file || !os || os === "unknown" || /[\u0000-\u001f\u007f]/.test(file)) return "";
  const ps = os === "windows";
  // A backslash in a POSIX file name is refused too: fish, a common $SHELL,
  // reads \' inside single quotes as a quote, so no quoting holds there.
  if (!ps && file.includes("\\")) return "";
  const q = ps ? psQuote : posixQuote;
  const base = file.split(/[\\/]/).pop() ?? "";
  if (fix === "sha_comment") {
    return ps
      ? `Select-String -CaseSensitive -Pattern 'uses: [^ ]+@[0-9a-f]{40}\\s*$' -LiteralPath ${q(file)}`
      : `grep -nE 'uses: [^ ]+@[0-9a-f]{40}[[:space:]]*$' ${q(file)}`;
  }
  const lock = (ps && LOCKFILE_COMMANDS_PS[base]) || LOCKFILE_COMMANDS[base];
  if (lock) {
    // A manifest in a subfolder gets its lockfile beside it. Windows
    // PowerShell 5.1 has no &&, so the command runs only when the folder
    // change worked ($?).
    const dir = file.slice(0, Math.max(0, file.length - base.length - 1));
    if (!dir || dir === ".") return lock;
    return ps ? `Set-Location -LiteralPath ${q(dir)}; if ($?) { ${lock} }` : `cd ${q(dir)} && ${lock}`;
  }
  if (/^requirements.*\.(txt|in)$/.test(base)) return `uv pip compile ${q(file)} -o ${q(file)}`;
  return "";
}

// BEGIN CODE SECURITY FIXES
export const FIX_ROWS: Record<string, FixRow> = {
  // Engine installs (internal/secengine Block*, the cmd and IaC extras).
  "engine:managed_node_uses_org_mirror": { who: "org", words: "Your organization manages this machine, so scanner engines come only from its server, and that server does not provide {subject} yet.", actions: [RELAY, { kind: "ask", note: "Please add {subject} to our organization's scanner mirror (Coding agents > Policies > Governance > Online package checks and the org mirror) so Code security can install it on my machine." }] },
  "engine:scanner_source_not_allowed": { who: "org", words: "Your organization's policy does not allow {subject}'s download source on this machine.", actions: [RELAY, { kind: "ask", note: "Please allow a source for {subject} (Coding agents > Policies > Governance > Online package checks and the org mirror) so Code security can install it on my machine." }] },
  "engine:pin_owed": { who: "nobody", words: "This version of Observer carries no checked release of {subject} for this platform, so it cannot install one. Turn it off, or update Observer when a release adds one.", actions: [SWITCHES, UPDATES] },
  "engine:revoked": { who: "nobody", words: "The checked release of {subject} was withdrawn after a problem was found in it. Turn it off, or update Observer: a later release pins a new one.", actions: [SWITCHES, UPDATES] },
  "engine:archive_contents_unknown": { who: "org", words: "Your organization's mirror offers a {subject} archive this version of Observer cannot check. Ask your organization to mirror the release this version pins.", actions: [RELAY, { kind: "ask", note: "The scanner mirror offers a {subject} archive my Observer cannot check. Please mirror the release Observer pins for it." }] },
  "engine:mirror_fetch_failed": { who: "org", words: "Your organization's server did not answer with {subject}. Check this machine's connection to it, then try again.", actions: [{ kind: "place", place: "account" }, { kind: "ask", note: "Code security could not download {subject} from our organization's scanner mirror. Could you check the mirror?" }] },
  "engine:no_vendor_release": { who: "you", words: "{subject} publishes no release programs for this version, so there is nothing to install from the vendor. Trivy already checks the same files; you can turn {subject} off.", actions: [{ kind: "vendor", href: "https://github.com/Checkmarx/kics/blob/v2.2.0/docs/getting-started.md", label: "KICS install page" }, SWITCHES] },

  // Dependency runs, ecosystems and gaps (internal/secscan/depscan).
  "deps:database_missing": { who: "you", words: "No vulnerability database is installed for this ecosystem.", actions: [DATABASES] },
  "deps:database_not_accepted": { who: "you", words: "The vulnerability databases are not downloaded: they wait for your one-time accept.", actions: [DATABASES] },
  "deps:lookup_not_chosen": { who: "you", words: "No package lookup is chosen yet: download the databases or use the SuperBased lookup.", actions: [LOOKUP, DATABASES] },
  "deps:remote_not_accepted": { who: "you", words: "The SuperBased lookup is chosen, but you have not accepted it.", actions: [LOOKUP] },
  "deps:remote_unavailable": { who: "nobody", words: "The SuperBased lookup could not be reached. Scan again later, or download the databases to check offline.", actions: [SCAN_AGAIN, DATABASES] },
  "deps:remote_lookup_failed": { who: "nobody", words: "The SuperBased lookup could not fetch some packages' advisories. Scan again later, or download the databases to check offline.", actions: [SCAN_AGAIN, DATABASES] },
  "deps:not_installed": { who: "you", words: "The package scanner is not installed.", actions: [SETUP, PACKAGES] },
  "deps:not_compiled": { who: "nobody", words: "This scanner is not part of this build of Observer.", actions: [COMPONENTS] },
  "deps:unsupported_platform": { who: "nobody", words: "This scanner does not run on this platform.", actions: [] },
  "deps:match_failed": { who: "you", words: "Matching failed. Scan again; if it keeps failing, check the install.", actions: [SCAN_AGAIN, PACKAGES] },
  "deps:self_test_failed": { who: "you", words: "The scanner's self-test failed, so its answer is not trusted. Check the install, then scan again.", actions: [PACKAGES, SCAN_AGAIN] },
  "deps:self_test_records_dropped": { who: "you", words: "Most advisories in this database could not be read, so its answer is not trusted. Download the database again; if it stays, update Observer.", actions: [DATABASES, UPDATES] },
  "deps:unreadable_records": { who: "you", words: "Some advisories in this database could not be read, so this was only partly checked. Download the database again; if it stays, update Observer.", actions: [DATABASES, UPDATES] },
  "deps:engine_failed": { who: "you", words: "The scanner stopped with an error. Check the install, then scan again.", actions: [PACKAGES, SCAN_AGAIN] },
  "deps:no_self_test_for_ecosystem": { who: "nobody", words: "This build has no self-test for this ecosystem, so a clean answer could not be trusted and none is claimed.", actions: [] },
  "deps:isolation_refused": { who: "you", words: "The isolated scan could not start on this machine.", actions: [SANDBOX] },
  "deps:extractor_failed": { who: "nobody", words: "A dependency file could not be read.", actions: [COVERAGE] },
  "deps:unpinned_version": { who: "you", words: "No exact version is pinned. Commit a lockfile to the project so it can be checked.", actions: [LOCK_TERMINAL] },
  "deps:lockfile_too_large": { who: "nobody", words: "The package-lock.json is over 64 MB, the most this scan reads, so its local entries were not checked. The limit is fixed in this version of Observer.", actions: [] },
  "deps:no_lockfile": { who: "you", words: "The project has no lockfile. Commit one so its exact versions can be checked.", actions: [LOCK_TERMINAL] },
  "deps:pinned_by_sha_no_version": { who: "you", words: "A GitHub Actions step is pinned by a commit with no version comment. Add the version as a comment after the SHA.", actions: [{ kind: "project_terminal", fix: "sha_comment" }] },
  "deps:artifact_too_large": { who: "nobody", words: "A build artifact is over 256 MB, the most this scan reads, so it was not checked. The limit is fixed in this version of Observer.", actions: [] },
  "deps:go_version_unknown": { who: "nobody", words: "A Go program's toolchain version could not be read (a development build), so its standard library was not checked.", actions: [] },
  "deps:no_extractor": { who: "nobody", words: "This build has no reader for this file type.", actions: [] },
  "deps:needs_online_lookup": { who: "you", words: "This file is checked only online: turn on online package checks, then scan with online checks.", actions: [PACKAGES, SCAN_AGAIN] },
  "deps:no_advisory_data": { who: "nobody", words: "No vulnerability database publishes advisories for this ecosystem, so it cannot be checked.", actions: [] },
  "deps:submodule_pins_unreadable": { who: "nobody", words: "The git submodule pins could not be read.", actions: [] },
  "deps:submodule_check_failed": { who: "nobody", words: "The online check of a git submodule's pinned commit failed. Scan again later.", actions: [SCAN_AGAIN] },
  "deps:no_database_offered": { who: "nobody", words: "Observer downloads no database for this ecosystem.", actions: [] },
  "deps:no_canary": { who: "nobody", words: "This build has no self-test for this OS release.", actions: [] },
  "deps:not_supported_on_windows": { who: "nobody", words: "This package format is not checked on Windows.", actions: [] },
  "deps:no_os_release": { who: "nobody", words: "The image has no os-release file, so its OS packages cannot be matched.", actions: [] },
  "deps:distribution_not_supported": { who: "nobody", words: "This Linux distribution is not supported in this build.", actions: [] },
  "deps:release_not_supported": { who: "nobody", words: "This OS release is not supported.", actions: [] },
  "deps:feed_unavailable": { who: "you", words: "The OS release database could not be fetched.", actions: [DATABASES] },
  "deps:release_not_published": { who: "nobody", words: "No database is published for this OS release.", actions: [] },
  "deps:other_release_package": { who: "nobody", words: "A package of another OS release was not matched.", actions: [] },
  "deps:image_entry_refused": { who: "nobody", words: "A package database in the image could not be read safely.", actions: [] },
  "deps:no_os_packages": { who: "nobody", words: "The image has no OS package database.", actions: [] },
  "deps:database_link_failed": { who: "you", words: "The OS release database could not be used for the scan. Download it again.", actions: [DATABASES] },

  // Whether the app reaches the affected code (internal/secreach).
  "reach:no_codeintel_index": { who: "you", words: "Code intelligence has not indexed this language's files in this project yet. Index the project, then scan again.", actions: [{ kind: "place", place: "intelligence_settings", label: "Index the project (Settings > Intelligence)" }, SCAN_AGAIN] },
  // Not sent by the daemon: the drawer shows it for no_codeintel_index while code intelligence is off.
  "reach:codeintel_off": { who: "you", words: "Code intelligence is off on this machine, so whether your app imports this package is not checked.", actions: [{ kind: "button", button: "codeintel_on" }, CODEINTEL] },
  "reach:no_import_data": { who: "nobody", words: "Observer reads no import list for this ecosystem's language yet.", actions: [] },
  "reach:no_import_mapping": { who: "nobody", words: "Observer maps no imports for this ecosystem yet.", actions: [] },
  "reach:no_advisory_record": { who: "you", words: "The advisory is not in the local database.", actions: [DATABASES] },
  "reach:import_list_incomplete": { who: "nobody", words: "Some files could not be read, so a missing import proves nothing.", actions: [] },
  "reach:not_a_library": { who: "nobody", words: "The Go toolchain is not an import, so there is nothing to look for.", actions: [] },
  "reach:no_artifact_mapping": { who: "nobody", words: "No rule reads this kind of build artifact.", actions: [] },
  "reach:no_name_mapping": { who: "nobody", words: "This Python distribution's import names are not known.", actions: [] },
  "reach:rust_use_only": { who: "nobody", words: "The crate is in no use declaration, and other paths are not indexed.", actions: [] },
  "reach:reach_pending": { who: "nobody", words: "Still being checked; look again shortly.", actions: [] },
  "reach:stripped_binary": { who: "nobody", words: "The program was built without symbols, so its calls cannot be read.", actions: [] },
  "reach:symbol_check_failed": { who: "nobody", words: "The check failed. Scan again.", actions: [SCAN_AGAIN] },
  "reach:out_of_memory": { who: "you", words: "The Go source check ran out of memory (12 GiB per go.mod unless you set another limit).", actions: [REACH_GO("source_memory_mib", "Go source check memory limit")] },
  "reach:timed_out": { who: "you", words: "The check passed its time limit: 90 seconds per program (fixed), or 1200 seconds per go.mod for the Go source check unless you set another limit.", actions: [REACH_GO("source_timeout_seconds", "Go source check time limit")] },
  "reach:no_toolchain": { who: "you", words: "No Go toolchain is installed, so Go source is not checked.", actions: [GO_DL] },
  "reach:unsupported_binary_format": { who: "nobody", words: "This program format is not supported.", actions: [] },
  "reach:binary_cap": { who: "nobody", words: "One scan checks 16 Go programs; the rest were not checked. The limit is fixed in this version of Observer.", actions: [] },
  "reach:module_cap": { who: "you", words: "The Go source check runs 16 go.mod files unless you set another limit (up to 64); the rest were not checked.", actions: [REACH_GO("source_max_modules", "Go source check go.mod limit")] },
  "reach:toolchain_too_old": { who: "you", words: "The go.mod needs a newer Go than the one installed here.", actions: [GO_DL] },
  "reach:modules_not_downloaded": { who: "you", words: "A required Go module is not downloaded. Run go mod download in the project, then scan again.", actions: [{ kind: "terminal", command: "go mod download", label: "Open a terminal with go mod download typed in" }, SCAN_AGAIN] },
  "reach:no_useful_list": { who: "nobody", words: "The advisory has no useful function list.", actions: [] },
  "reach:could_not_tell": { who: "nobody", words: "The reviewers could not agree on a function list.", actions: [] },
  "reach:list_stale": { who: "you", words: "The advisory changed after its function list was made. Refresh the databases.", actions: [DATABASES] },
  "reach:package_not_imported": { who: "nobody", words: "The app's own files do not import it.", actions: [] },
  "reach:app_files_incomplete": { who: "nobody", words: "Not every app file could be read.", actions: [] },
  "reach:parser_unavailable": { who: "nobody", words: "The parser could not start on this machine.", actions: [] },
  "reach:not_in_build": { who: "nobody", words: "The parser is not part of this build of Observer (it leaves code intelligence out), so the function list was not checked.", actions: [COMPONENTS] },

  // Exploit data (internal/secexploit).
  "exploit:unavailable": { who: "you", words: "No exploit data is on this machine: it comes with the vulnerability databases. Download or refresh them.", actions: [DATABASES] },
  "exploit:kev_unavailable": { who: "you", words: "The CISA KEV list is not on this machine. Download or refresh the databases.", actions: [DATABASES] },
  "exploit:epss_unavailable": { who: "you", words: "EPSS scores are not on this machine. Download or refresh the databases.", actions: [DATABASES] },

  // Try this upgrade (internal/secupgrade readiness).
  "upgrade:not_linux": { who: "nobody", words: "Try this upgrade runs on Linux and WSL for now.", actions: [] },
  "upgrade:sandbox_off": { who: "you", words: "Sandboxed terminals are off on this machine.", actions: [{ kind: "button", button: "sandbox_on" }, SANDBOX] },
  "upgrade:no_bwrap": { who: "you", words: "bubblewrap (bwrap) is not installed. The Sandbox isolation card sets it up, or install it yourself.", actions: [SANDBOX, BWRAP_APT] },
  "upgrade:sandbox_unavailable": { who: "you", words: "The sandbox cannot start here.", actions: [SANDBOX] },
  "upgrade:egress_closed": { who: "you", words: "This machine's sandbox network setting reaches no package registry.", actions: [SANDBOX] },
  "upgrade:egress_rules_unreadable": { who: "you", words: "The sandbox host list could not be read.", actions: [SANDBOX_HOSTS] },
  "upgrade:no_registry_host": { who: "you", words: "The sandbox host list allows none of the registry hosts this upgrade needs: add them, or clear the list.", actions: [SANDBOX_HOSTS, { kind: "ask", note: "Please allow the package registry hosts in our organization's sandbox host list so Try this upgrade can run on my machine." }] },
  "upgrade:tool_missing": { who: "you", words: "{subject} is not installed on this machine. Install it, then open Try this upgrade again.", actions: [{ kind: "tool_install" }] },
  "upgrade:busy": { who: "nobody", words: "Another upgrade trial or lookup is running; wait for it to finish.", actions: [] },

  // What to do with a finished trial (internal/secupgrade ResultFixReasons); the line's folder is the project.
  "result:no_git_identity": {
    who: "you",
    words: "git has no name and email for this folder, so a branch cannot be made in your name. Set them for this repository only: put your name and email into the typed commands, press Enter, then check again.",
    actions: [{ kind: "terminal", command: 'git config --local user.name "Your Name" && git config --local user.email "you@example.com"', label: "Open a terminal in the project with the two commands typed in (put in your name and email before you press Enter)" }],
  },
  "result:folder_has_changes": { who: "you", words: "Your folder has changes of its own. Commit or stash them, then check again, or create a branch instead.", actions: [{ kind: "terminal", command: "", label: "Open a terminal in the project" }] },
  "result:no_remote": { who: "you", words: "This repository has no remote to push a branch to. Add one with its address, then push the branch.", actions: [{ kind: "terminal", command: "git remote add origin ", label: "Open a terminal in the project with git remote add typed in" }] },
  "result:no_github_remote": { who: "you", words: "A pull request on another host is made there: push the branch, then open the pull request on that host.", actions: [{ kind: "copy", command: "git push -u {subject}", label: "Copy the push command" }] },
  "result:no_gh": { who: "you", words: "The GitHub command line (gh) is not installed on this machine. Install it, then check again.", actions: [{ kind: "tool_install" }] },

  // A held commit's approval on a managed machine (the drawer).
  "approve:managed": { who: "org", words: "Approving it is managed by your organization.", actions: [{ kind: "ask", note: "A commit on my machine is held by a Code security finding. Could you approve it, or let me approve held commits here (Security)?" }] },

  // Sorting findings with a model (cmd/observer security_triage.go).
  "family:off": { who: "you", words: "This check is off.", actions: [SWITCHES] },
  "family:not_selected": { who: "you", words: "This check's components are not selected on this machine.", actions: [COMPONENTS] },
  "family:not_in_build": { who: "nobody", words: "This check is not part of this build of Observer.", actions: [] },
  "family:not_running": { who: "you", words: "This check is on but does not run here yet.", actions: [SETUP] },
  "switch:org_managed": {
    who: "org",
    words: "Your organization decides which scanners run on this machine.",
    actions: [COMPONENTS, { kind: "ask", note: "Please allow these Code security scanners on my machine: " }],
  },
  "githooks:hooks_outside_repo": {
    who: "you",
    words: "Git's hooks directory for this repository is outside it, so Observer does not write there.",
    actions: [{ kind: "terminal", command: "git config --show-origin --get core.hooksPath", label: "Open a terminal that shows where core.hooksPath is set" }],
  },
  "packages:index_download_off": {
    who: "you",
    words: "The signed package list is not downloaded on this machine.",
    actions: [{ kind: "setting", section: "guard", key: "security.deps.index_download", label: "Package index download setting" }],
  },
  "component:not_available": { who: "org", words: "{subject} is not available to this machine.", actions: [COMPONENTS, { kind: "ask", note: "Please allow the {subject} component on my machine so Code security can run it." }] },
  "component:not_entitled": { who: "org", words: "{subject} is not part of your plan.", actions: [COMPONENTS, { kind: "ask", note: "Please allow the {subject} component on my machine so Code security can run it." }] },
  "component:policy_denied": { who: "org", words: "Your organization's policy turns {subject} off on this machine.", actions: [COMPONENTS, { kind: "ask", note: "Please allow the {subject} component on my machine so Code security can run it." }] },
  "component:policy_unlisted": { who: "org", words: "Your organization's policy does not list {subject}.", actions: [COMPONENTS, { kind: "ask", note: "Please allow the {subject} component on my machine so Code security can run it." }] },
  "component:above_ceiling": { who: "you", words: "{subject} is above this machine's own component limit.", actions: [COMPONENTS] },
  "component:denied": { who: "you", words: "{subject} is turned off in this machine's component settings.", actions: [COMPONENTS] },
  "component:denied_dependency": { who: "you", words: "{subject} needs a component that is turned off.", actions: [COMPONENTS] },
  "component:requires_not_compiled": { who: "nobody", words: "{subject} needs a component this build does not include.", actions: [] },
  "component:not_compiled": { who: "nobody", words: "This build does not include {subject}.", actions: [] },
  "module:inactive": { who: "you", words: "The security module is off on this machine, so no project is scanned.", actions: [COMPONENTS] },
  "module:unverified": { who: "you", words: "Observer could not confirm the security module is running. Restart Observer, then open this page again.", actions: [RESTART, COMPONENTS] },
  // A dashboard the daemon serves restarts it; a standalone `observer
  // dashboard` cannot, and its Restart control says to run observer start.
  "module:no_daemon": { who: "you", words: "Observer could not see its daemon running, so nothing is scanned. Restart Observer.", actions: [RESTART] },
  "triage:not_selected": { who: "you", words: "Sorting findings with a model is off on this machine.", actions: [SWITCHES] },
  "triage:not_built": { who: "nobody", words: "Sorting with a model is not part of this build of Observer.", actions: [COMPONENTS] },
  "triage:no_model": { who: "you", words: "No model is chosen, so nothing can be sorted.", actions: [{ kind: "button", button: "judge_model" }] },
  "triage:blocked": { who: "you", words: "This project's code may only go to a model on this machine.", actions: [{ kind: "button", button: "judge_model" }] },

  // The scan dialog's online package check (cmd/observer, internal/dashapi).
  "online:online_checks_off": { who: "you", words: "Online package checks are off.", actions: [PACKAGES] },
  "online:disclosure_not_shown": { who: "you", words: "The online checks' disclosure is not accepted.", actions: [PACKAGES] },
  "online:online_needs_scalibr": { who: "you", words: "Online checks need SCALIBR, which is off.", actions: [SWITCHES] },
  "online:online_unavailable": { who: "nobody", words: "No online check could be set up in this build.", actions: [COMPONENTS] },
  "online:config_unreadable": { who: "you", words: "Observer could not read its settings file.", actions: [{ kind: "link", to: "/settings", label: "Settings" }] },
};
// END CODE SECURITY FIXES

/** fixFor is the row of `family:code`, or null. */
export function fixFor(family: string, code: string | null | undefined): FixRow | null {
  if (!code) return null;
  return FIX_ROWS[`${family}:${code}`] ?? null;
}

/** fillSubject puts the subject into a row's text. */
export function fillSubject(text: string, subject?: string): string {
  return text.split("{subject}").join(subject || "it");
}

/** settingKeyHref opens Settings at one key's own row. */
export function settingKeyHref(section: string, key: string): string {
  return `/settings?section=${encodeURIComponent(section)}&key=${encodeURIComponent(key)}`;
}
