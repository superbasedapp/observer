import { Link } from "react-router-dom";
import { Button } from "@/components/primitives";
import { GatedLink } from "@/components/GatedLink";
import { useHrefGate } from "@/lib/governance";
import { NAV_ITEMS } from "@/lib/nav";
import { pageRequestLink } from "@/lib/requestEntry";
import { FIX_BUTTON_LABEL, fixRowOf, type FixAction, type FixButton } from "@/lib/secAssessFixes";
import { PLACES } from "@/lib/settingsPlaces";
import { pathNavId } from "@/lib/visibility";
import { assessSettingHref, assessSettingLabel } from "./AssessSettingLink";

// AssessReasonFix is "what to do about it" under a reason on the security assessment
// screens (operator rule 2026-12-15: no dead ends). It reads one row of the
// table of fixes (lib/secAssessFixes.ts) by key and renders the sentence and the
// actions: a link to the exact place, a link to the exact setting, or a button
// the screen supplies. A place an organization may hide goes through GatedLink;
// where it is hidden the screen says so and adds the existing "Ask your
// organization" request. A reason nobody on these screens can change says so
// plainly, with no link. A button the screen does not supply is not drawn, so a
// button never promises what its screen cannot do.

/** One button a screen supplies: what it does, and whether it is working. */
export type FixButtonHandler = { run: () => void; busy?: boolean; label?: string };

/** The buttons a screen supplies, by id. */
export type FixButtons = Partial<Record<FixButton, FixButtonHandler>>;

/** FixLink is a link to a place this dashboard shows; hidden by the organization, it names that and offers the request. */
export function FixLink({ href, label, testId, extra }: { href: string; label: string; testId: string; extra?: Record<string, string> }) {
  const gate = useHrefGate()(href);
  const navId = pathNavId(href, NAV_ITEMS);
  return (
    <span className="inline-flex flex-wrap items-baseline gap-x-2" data-testid={testId} {...extra}>
      <GatedLink to={href} className="text-accent hover:underline">
        {label}
      </GatedLink>
      {gate === "managed" && (
        <Link to={pageRequestLink(navId ?? undefined)} className="text-accent hover:underline" data-testid="assess-reason-fix-ask">
          Ask your organization
        </Link>
      )}
    </span>
  );
}

function ActionView({ a, buttons }: { a: FixAction; buttons: FixButtons }) {
  if (a.kind === "setting") {
    const label = assessSettingLabel(a.key);
    if (label === "") return null;
    return <FixLink href={assessSettingHref(a.key)} label={`Open the setting "${label}"`} testId="assess-setting-link" extra={{ "data-setting": a.key }} />;
  }
  if (a.kind === "place") {
    const p = PLACES[a.place];
    return <FixLink href={p.href} label={`Open ${p.label}`} testId="assess-reason-fix-place" extra={{ "data-place": a.place }} />;
  }
  const h = buttons[a.id];
  if (!h) return null;
  return (
    <Button size="sm" variant="secondary" loading={h.busy} onClick={h.run} data-testid="assess-reason-fix-button" data-button={a.id}>
      {h.label ?? FIX_BUTTON_LABEL[a.id]}
    </Button>
  );
}

/**
 * AssessReasonFix renders the row of `fix` (a key of the table of fixes). `compact`
 * leaves the sentence out and draws only the actions, for a line whose own
 * words already say the reason. A key with no row renders nothing.
 */
export function AssessReasonFix({ fix, buttons = {}, compact = false }: { fix: string; buttons?: FixButtons; compact?: boolean }) {
  const row = fixRowOf(fix);
  if (!row) return null;
  const who = row.who === "someone" && row.by ? `${row.by} can change this. ` : "";
  return (
    <div className="mt-1 space-y-1" data-testid="assess-reason-fix" data-fix={fix} data-who={row.who}>
      {!compact && (
        <p className="m-0 break-words text-[11.5px] text-fg-2" data-testid="assess-reason-fix-text">
          {`${who}${row.text}`}
        </p>
      )}
      {row.actions.length > 0 && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px]" data-testid="assess-reason-fix-actions">
          {row.actions.map((a, i) => (
            <ActionView key={`${a.kind}-${i}`} a={a} buttons={buttons} />
          ))}
        </div>
      )}
    </div>
  );
}

/** jumpTo brings an element of the screen into view and puts focus on it, opening any closed details around it first. A null element does nothing. */
export function jumpTo(el: Element | null | undefined): void {
  if (!el) return;
  for (let d = el.closest("details"); d; d = d.parentElement?.closest("details") ?? null) d.open = true;
  el.scrollIntoView?.({ block: "center" });
  if (el instanceof HTMLElement) el.focus();
}

/** jumpToTestId is jumpTo for the element carrying a data-testid. */
export function jumpToTestId(id: string): void {
  jumpTo(Array.from(document.querySelectorAll("[data-testid]")).find((n) => n.getAttribute("data-testid") === id));
}
