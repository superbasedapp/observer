import { createContext, useContext, useState } from "react";
import { GatedLink } from "@/components/GatedLink";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { useGovernance } from "@/lib/governance";
import { askOrganizationLink } from "@/lib/requestEntry";
import { PLACES } from "@/lib/settingsPlaces";
import { onlineHref } from "@/lib/visibility";
import { isEnrolled } from "@/lib/governance";
import { fillSubject, fixFor, projectFixCommand, settingKeyHref, TOOL_INSTALL, type FixAction, type FixRow } from "@/lib/codeSecurityFixes";
import { useScanOpener } from "@/lib/scanOpener";
import { useHostOS } from "@/lib/keyPlatform";
import { requestRestart } from "@/lib/restartControl";
import { JudgeModelForm, TurnOnCodeIntelButton, TurnOnSandboxButton } from "@/components/security/InlineFixes";

// FixActions renders one reason's fix from lib/codeSecurityFixes: its words
// (unless the line around it already says them) and each action as a link or
// button. An organization's place opens its dashboard in a new tab when the
// machine knows a safe address, and is named in words otherwise; "Ask
// organization" opens the Requests page with the message written in.
//
// Working surface: calm register, zero delight elements.

const LINK = "text-accent underline decoration-dotted underline-offset-2 hover:text-fg-1";

/** FixFolderContext is the project folder of the lines inside it (a
 *  finding's drawer, a project's card): a terminal fix opens there. */
export const FixFolderContext = createContext<string | undefined>(undefined);

/** FixActions shows the fix of `family:code` (nothing when the table has no row). */
export function FixActions({
  family,
  code,
  subject,
  showWords = true,
  className,
  onFixed,
  localOnly,
  folder,
  file,
  only,
  omit,
}: {
  family: string;
  code: string | null | undefined;
  /** The engine, tool or language the line is about ({subject} in the row). */
  subject?: string;
  /** false when the line around it already says what is wrong. */
  showWords?: boolean;
  className?: string;
  /** Called after an in-place fix, so the line around it reads again. */
  onFixed?: () => void;
  /** The model form says only a model on this machine may be used. */
  localOnly?: boolean;
  /** The project folder a terminal fix opens in (else FixFolderContext). */
  folder?: string;
  /** The file the line is about, for a fix typed in for that file. */
  file?: string;
  /** Only these kinds of action (a per-file line under a group). */
  only?: FixAction["kind"][];
  /** Leave these kinds out (a line that already has its own request link). */
  omit?: FixAction["kind"][];
}) {
  const row = fixFor(family, code);
  if (!row) return null;
  return (
    <FixRowView
      row={row}
      subject={subject}
      showWords={showWords}
      className={className}
      testId={`fix-${family}-${code}`}
      onFixed={onFixed}
      localOnly={localOnly}
      folder={folder}
      file={file}
      only={only}
      omit={omit}
    />
  );
}

/** FixRowView renders a row already looked up. */
export function FixRowView({
  row,
  subject,
  showWords = true,
  className,
  testId,
  onFixed,
  localOnly,
  folder,
  file,
  only,
  omit,
}: {
  row: FixRow;
  subject?: string;
  showWords?: boolean;
  className?: string;
  testId?: string;
  onFixed?: () => void;
  localOnly?: boolean;
  folder?: string;
  file?: string;
  only?: FixAction["kind"][];
  omit?: FixAction["kind"][];
}) {
  const gov = useGovernance().data;
  const dock = useOptionalLaunchDock();
  const contextFolder = useContext(FixFolderContext);
  const where = folder ?? contextFolder;
  // "Ask organization" and the organization's own pages only where this
  // machine belongs to one.
  const enrolled = isEnrolled(gov);
  const places = gov?.online?.places ?? {};
  // A terminal needs the dock; a terminal in the project also needs to know
  // the project's folder.
  const shown = row.actions.filter((a) =>
    (only && !only.includes(a.kind)) || omit?.includes(a.kind)
      ? false
      : a.kind === "org" || a.kind === "ask"
      ? enrolled
      : a.kind === "terminal"
        ? !!dock
        : a.kind === "project_terminal"
          ? !!dock && !!where
          : true,
  );
  return (
    <span className={className} data-testid={testId}>
      {showWords && <span>{fillSubject(row.words, subject)} </span>}
      {row.who === "org" && !enrolled && <span>Ask your organization's administrator. </span>}
      {shown.map((a, i) => (
        <span key={i} className="mr-2 inline-block">
          <ActionView
            a={a}
            subject={subject}
            places={places}
            openTerminal={dock ? (command, f) => dock.openNewTerminalWithCommand(command, f ?? where) : undefined}
            onFixed={onFixed}
            localOnly={localOnly}
            folder={where}
            file={file}
          />
        </span>
      ))}
    </span>
  );
}

function ActionView({
  a,
  subject,
  places,
  openTerminal,
  onFixed,
  localOnly,
  folder,
  file,
}: {
  a: FixAction;
  subject?: string;
  places: Record<string, { href?: string; label: string }>;
  openTerminal?: (command: string, folder?: string) => void;
  onFixed?: () => void;
  localOnly?: boolean;
  folder?: string;
  file?: string;
}) {
  const openScan = useScanOpener();
  // The typed-in fix is written for the shell the daemon's own terminal
  // runs (PowerShell on a native Windows daemon).
  const hostOS = useHostOS();
  switch (a.kind) {
    case "link":
      return (
        <GatedLink to={a.to} className={LINK}>
          {a.label}
        </GatedLink>
      );
    case "place": {
      const p = PLACES[a.place];
      return (
        <GatedLink to={p.href} className={LINK}>
          {a.label ?? p.label}
        </GatedLink>
      );
    }
    case "setting":
      return (
        <GatedLink to={settingKeyHref(a.section, a.key)} className={LINK} data-testid={`fix-setting-${a.key}`}>
          {a.label}
        </GatedLink>
      );
    case "org": {
      const p = places[a.place];
      const href = onlineHref(p?.href);
      const label = p?.label ?? "your organization's dashboard";
      return href ? (
        <a href={href} target="_blank" rel="noreferrer" className={LINK} data-testid="fix-org-link">
          Open {label} on your organization's dashboard
        </a>
      ) : (
        <span>Your administrator changes this in {label} on your organization's dashboard.</span>
      );
    }
    case "ask":
      return (
        <GatedLink to={askOrganizationLink(fillSubject(a.note, subject))} className={LINK} data-testid="fix-ask-org">
          Ask organization...
        </GatedLink>
      );
    case "vendor":
      return (
        <a href={a.href} target="_blank" rel="noreferrer" className={LINK}>
          {a.label}
        </a>
      );
    case "terminal":
      return (
        <button type="button" className={LINK} onClick={() => openTerminal?.(a.command, folder)} data-testid="fix-terminal">
          {a.label}
        </button>
      );
    case "project_terminal": {
      const command = projectFixCommand(a.fix, file, hostOS);
      return (
        <button type="button" className={LINK} onClick={() => openTerminal?.(command, folder)} data-testid="fix-project-terminal">
          {command ? "Open a terminal in the project with the fix typed in" : "Open a terminal in the project"}
        </button>
      );
    }
    case "scan_again":
      // Outside the page, or while the header's Scan cannot start, the
      // Projects tab says why and scans from there.
      return openScan ? (
        <button type="button" className={LINK} onClick={() => openScan()} data-testid="fix-scan-again">
          Scan again
        </button>
      ) : (
        <GatedLink to="/code-security?tab=projects" className={LINK} data-testid="fix-scan-again">
          Scan again from Projects
        </GatedLink>
      );
    case "restart":
      return (
        <button type="button" className={LINK} onClick={() => requestRestart()} data-testid="fix-restart">
          Restart Observer
        </button>
      );
    case "copy":
      return <CopyCommand command={fillSubject(a.command, subject)} label={a.label} />;
    case "button":
      if (a.button === "sandbox_on") return <TurnOnSandboxButton onDone={onFixed} />;
      if (a.button === "codeintel_on") return <TurnOnCodeIntelButton onDone={onFixed} />;
      return (
        <span className="mt-1 block">
          <JudgeModelForm onDone={onFixed} localOnly={localOnly} />
        </span>
      );
    case "tool_install": {
      // Every tool a trial can need has its page (the Go fix-table test).
      const t = TOOL_INSTALL[subject ?? ""];
      return t ? (
        <a href={t.href} target="_blank" rel="noreferrer" className={LINK}>
          {t.label}
        </a>
      ) : null;
    }
  }
}

/** CopyCommand shows a command to run elsewhere and copies it on a click. */
function CopyCommand({ command, label }: { command: string; label: string }) {
  const [copied, setCopied] = useState<boolean | null>(null);
  return (
    <span className="inline-flex flex-wrap items-center gap-2" data-testid="fix-copy">
      <code className="break-all font-mono text-fg-1">{command}</code>
      <button
        type="button"
        className={LINK}
        onClick={() => {
          const done = navigator.clipboard?.writeText(command);
          if (!done) {
            setCopied(false);
            return;
          }
          done.then(
            () => setCopied(true),
            () => setCopied(false),
          );
        }}
      >
        {label}
      </button>
      {copied === true && <span role="status">Copied.</span>}
      {copied === false && <span role="status">This browser did not allow copying: select the command and copy it.</span>}
    </span>
  );
}
