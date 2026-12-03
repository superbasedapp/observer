// GuidanceNotice - how the node dashboard shows an unavailable or refused
// state (apps seam build contract 2.9, decision D8): why, the next step, the
// command for this OS with a copy button, and a deep link to where the step
// happens. The copy comes from lib/unavailableGuidance.ts (the mirror of
// internal/planechoice/guidance.go); this file only lays it out.
//
// Two shapes: GuidanceEmptyState stands in for a page or a panel,
// GuidanceCallout sits above content that still renders (history stays
// readable while capture is off).

import type { ReactNode } from "react";
import { GatedLink } from "@/components/GatedLink";
import { Callout, EmptyState } from "@/components/primitives";
import { CopyOnClick } from "@/components/CopyOnClick";
import {
  commandFor,
  guidanceFor,
  guidanceOS,
  isExternalLink,
  linkHref,
  linkLabel,
  type Guidance,
  type GuidanceOS,
  type GuidanceState,
} from "@/lib/unavailableGuidance";

/** The viewer's OS (the dashboard runs on the machine it describes). */
function currentOS(): GuidanceOS {
  return guidanceOS(typeof navigator === "undefined" ? undefined : navigator.platform);
}

/** GuidanceCommand renders the step's command with a copy button. */
export function GuidanceCommand({ command }: { command: string }) {
  if (!command) return null;
  return (
    <CopyOnClick value={command} ariaLabel="Copy the command">
      <code data-testid="guidance-command" className="block break-all rounded-2 border border-line-2 bg-bg-2 px-2 py-1 font-mono text-[11.5px] text-fg-1">
        {command}
      </code>
    </CopyOnClick>
  );
}

/** GuidanceLink is the deep link: a dashboard route stays in the app, a docs
 *  URL opens in a new tab. */
export function GuidanceLink({ link, label }: { link: string; label?: string }) {
  const href = linkHref(link);
  const text = label ?? linkLabel(link);
  const cls = "text-[12px] font-semibold text-accent underline decoration-accent/40 underline-offset-2 hover:opacity-90";
  if (isExternalLink(href)) {
    return (
      <a href={href} target="_blank" rel="noreferrer" className={cls} data-testid="guidance-link">
        {text}
      </a>
    );
  }
  // A dashboard route goes through the visibility gate: a place the
  // organization hides here opens its online equivalent, or says it is
  // managed, never lands on a notice.
  return (
    <GatedLink to={href} className={cls} data-testid="guidance-link">
      {text}
    </GatedLink>
  );
}

type Props = {
  state: GuidanceState;
  /** Override the table's why (e.g. the missing component's own name). */
  why?: string;
  /** Override the table's next step (e.g. an edition list for a component
   *  the Developer edition does not carry). */
  next?: string;
  /** Override the command ("" = none). */
  command?: string;
  /** Extra detail under the next step (e.g. the daemon's own reason). */
  detail?: ReactNode;
  /** The OS for the command; defaults to the viewer's. */
  os?: GuidanceOS;
  /** An action that does the step in place (e.g. the Turn on button). */
  action?: ReactNode;
  children?: ReactNode;
};

function resolved(p: Props): { g: Guidance; why: string; next: string; command: string } {
  const g = guidanceFor(p.state);
  return { g, why: p.why ?? g.why, next: p.next ?? g.next, command: p.command ?? commandFor(g, p.os ?? currentOS()) };
}

/** GuidanceEmptyState stands in for a page or panel. */
export function GuidanceEmptyState(p: Props & { variant?: "card" | "inline" }) {
  const { g, why, next, command } = resolved(p);
  return (
    <div data-testid="guidance-empty" data-state={p.state} className={p.variant === "inline" ? undefined : "p-4 sm:p-6"}>
      <EmptyState illustration="setup" variant={p.variant ?? "card"} title={why} body={next}>
        <div className="space-y-2">
          {p.detail && <div className="text-[12px] text-fg-3">{p.detail}</div>}
          <GuidanceCommand command={command} />
          {p.action}
          {p.children}
          <div className="text-center">
            <GuidanceLink link={g.link} />
          </div>
        </div>
      </EmptyState>
    </div>
  );
}

/** GuidanceCallout sits above content that still renders. */
export function GuidanceCallout(p: Props & { tone?: "info" | "warn" }) {
  const { g, why, next, command } = resolved(p);
  return (
    <div data-testid="guidance-callout" data-state={p.state}>
      <Callout tone={p.tone ?? "info"} title={why} action={<GuidanceLink link={g.link} />}>
        <span>{next}</span>
        {p.detail && <span className="mt-1 block text-fg-3">{p.detail}</span>}
        {command && (
          <span className="mt-1.5 block">
            <GuidanceCommand command={command} />
          </span>
        )}
        {p.children}
      </Callout>
    </div>
  );
}
