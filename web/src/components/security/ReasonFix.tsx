import { useState } from "react";
import { Button } from "@/components/primitives";
import { GatedLink } from "@/components/GatedLink";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { ApiError, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { askOrganizationLink, componentRequestLink } from "@/lib/requestEntry";
import { commandOf, terminalRequest, type FixTerminal, type SecFix } from "@/lib/reasonFix";
import { useComponentSwitch } from "./ComponentSwitch";

// ReasonFix renders one reason of an Infrastructure security card (or the
// secret check) with its fix, so no reason is a dead end
// (docs/app-design-system.md "Every reason links to its fix"):
//
//   turn_on            a Turn on button: the same preview and confirm dialog
//                      as Code security's scanner switches
//   org_allow          a link to the exact setting on the organization's
//                      dashboard, and Ask organization (a prefilled request;
//                      nothing is sent until the person presses Send)
//   install_*          the card's own install (its accept dialog)
//   terminal           Open a terminal: a New Terminal on this machine with
//                      the command typed in, not run (the vendor's own
//                      install or sign-in; Observer never handles the
//                      credentials). Where no terminal can open, the command
//                      to copy.
//   open / link        an in-app page or the provider's page
//   retry              the card's own retry
//   nobody             the words alone (only for what no one can change
//                      here, e.g. a platform nuclei is not built for)

/** The card's own handlers for the kinds it runs itself. */
export type FixHandlers = {
  install?: (f: SecFix) => void;
  retry?: (f: SecFix) => void;
  /** Called after a Turn on was applied. */
  changed?: () => void;
  /** Reads the card again (a "Check again" next to an install: a tool the
   *  person installed some other way shows at once). */
  recheck?: () => void;
  busy?: boolean;
};

export function ReasonFix({
  fix,
  handlers,
  testid = "reason-fix",
  actionOnly = false,
}: {
  fix: SecFix;
  handlers?: FixHandlers;
  testid?: string;
  /** Show only the action, under a line the card words itself. */
  actionOnly?: boolean;
}) {
  return (
    <div className="space-y-1.5 text-[12.5px]" data-testid={testid} data-code={fix.code} data-kind={fix.kind}>
      {!actionOnly && <p className="m-0 text-fg-2">{fix.words}</p>}
      <FixAction fix={fix} handlers={handlers ?? {}} />
    </div>
  );
}

/** ReasonFixes renders a card's reasons, one under the other. */
export function ReasonFixes({ fixes, handlers, testid }: { fixes?: SecFix[] | null; handlers?: FixHandlers; testid?: string }) {
  if (!fixes || fixes.length === 0) return null;
  return (
    <div className="space-y-3" data-testid={testid ?? "reason-fixes"}>
      {fixes.map((f) => (
        <ReasonFix key={`${f.surface}:${f.code}:${f.provider ?? ""}:${f.host ?? ""}`} fix={f} handlers={handlers} />
      ))}
    </div>
  );
}

function FixAction({ fix, handlers }: { fix: SecFix; handlers: FixHandlers }) {
  switch (fix.kind) {
    case "turn_on":
      return <TurnOn fix={fix} changed={handlers.changed} />;
    case "org_allow":
      return <OrgAllow fix={fix} />;
    case "install_prowler":
    case "install_nuclei":
    case "install_templates":
      return (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            {handlers.install && (
              <Button size="sm" variant="primary" disabled={handlers.busy} onClick={() => handlers.install?.(fix)} data-testid="reason-fix-install">
                {fix.label}
              </Button>
            )}
            {handlers.recheck && (
              <Button size="sm" disabled={handlers.busy} onClick={() => handlers.recheck?.()} data-testid="reason-fix-recheck">
                Check again
              </Button>
            )}
          </div>
          {/* The same install in a terminal, where its output shows as it goes. */}
          {fix.command && <TerminalFix fix={fix} label="Install in a terminal" />}
        </div>
      );
    case "retry":
      return handlers.retry ? (
        <Button size="sm" disabled={handlers.busy} onClick={() => handlers.retry?.(fix)} data-testid="reason-fix-retry">
          {fix.label}
        </Button>
      ) : null;
    case "terminal":
      return <TerminalFix fix={fix} />;
    case "open":
      return fix.href ? (
        <GatedLink to={fix.href} className="text-accent underline" data-testid="reason-fix-open">
          {fix.label}
        </GatedLink>
      ) : null;
    case "link":
      return fix.href ? (
        <a href={fix.href} target="_blank" rel="noreferrer" className="text-accent underline" data-testid="reason-fix-link">
          {fix.label}
        </a>
      ) : null;
    default:
      return null;
  }
}

function TurnOn({ fix, changed }: { fix: SecFix; changed?: () => void }) {
  const name = fix.component_name || fix.label || "it";
  const flow = useComponentSwitch({ onChanged: changed, testid: "reason-fix-switch" });
  if (!fix.component) return null;
  return (
    <div className="space-y-1">
      <Button
        size="sm"
        variant="primary"
        disabled={flow.busy}
        onClick={() => void flow.start({ id: fix.component ?? "", name, turnOn: true })}
        data-testid="reason-fix-turn-on"
      >
        {fix.label || `Turn on ${name}`}
      </Button>
      {flow.notice ? (
        <p className="m-0 text-success" role="status">
          {flow.notice}
        </p>
      ) : null}
      {flow.error ? (
        <p className="m-0 text-danger" role="alert">
          {flow.error}
        </p>
      ) : null}
      {flow.dialog}
    </div>
  );
}

function OrgAllow({ fix }: { fix: SecFix }) {
  const org = fix.org_name || "your organization";
  const ask = fix.component
    ? componentRequestLink(fix.component, fix.request_message)
    : askOrganizationLink(fix.request_message ?? "");
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
      {fix.org_settings ? (
        <a href={fix.org_settings} target="_blank" rel="noreferrer" className="text-accent underline" data-testid="reason-fix-org-settings">
          Open {fix.org_settings_label || "the setting"} on {org}&apos;s dashboard
        </a>
      ) : null}
      <GatedLink to={ask} className="text-accent underline" data-testid="reason-fix-ask">
        {fix.label || "Ask organization"}
      </GatedLink>
    </div>
  );
}

function TerminalFix({ fix, label }: { fix: SecFix; label?: string }) {
  const dock = useOptionalLaunchDock();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copyOnly, setCopyOnly] = useState<string | null>(null);
  const [opened, setOpened] = useState(false);

  async function open() {
    setBusy(true);
    setErr(null);
    try {
      const t = await fetchJSON<FixTerminal>("/api/security/fix/terminal", undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(terminalRequest(fix)),
      });
      if (!dock) {
        setCopyOnly(t.text);
        return;
      }
      dock.launch({ token: t.token, tool: t.label, sessionId: "", hasProjectRoot: false });
      dock.typeWhenReady(t.token, t.text);
      setOpened(true);
    } catch (e) {
      const cmd = e instanceof ApiError ? commandOf(e.body) : null;
      if (cmd) setCopyOnly(cmd);
      else setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-1">
      {fix.command ? (
        <code className="block whitespace-pre-wrap break-all rounded-sm bg-bg-2 px-2 py-1 font-mono text-[12px] text-fg-1" data-testid="reason-fix-command">
          {fix.command}
        </code>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="primary" disabled={busy} onClick={() => void open()} data-testid="reason-fix-terminal">
          {label || fix.label || "Open a terminal"}
        </Button>
        {fix.command ? (
          <Button size="sm" onClick={() => void navigator.clipboard?.writeText(fix.command ?? "")} data-testid="reason-fix-copy">
            Copy
          </Button>
        ) : null}
      </div>
      {opened ? (
        <p className="m-0 text-fg-3" role="status">
          The command is typed into the new terminal. Read it, then press Enter to run it there.
        </p>
      ) : null}
      {copyOnly ? (
        <p className="m-0 text-fg-3" role="status" data-testid="reason-fix-copy-only">
          No terminal can open from this view. Run this in a terminal on this machine: <code className="font-mono">{copyOnly}</code>
        </p>
      ) : null}
      {err ? (
        <p className="m-0 text-danger" role="alert">
          {err}
        </p>
      ) : null}
    </div>
  );
}
