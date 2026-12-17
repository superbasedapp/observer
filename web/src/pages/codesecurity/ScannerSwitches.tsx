import { useEffect, useMemo } from "react";
import { Link } from "react-router-dom";
import { componentRequestLink } from "@/lib/requestEntry";
import { Callout, Card, Pill, Toggle } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { useComponentSwitch } from "@/components/security/ComponentSwitch";
import type { ApiState } from "@/lib/useApi";
import type { CatalogReport, ComponentsStateResponse } from "@/lib/componentState";
import { buildScannerRows, type DriverFacts, type ScannerRow } from "@/lib/securityComponents";
import { splitReasonCode, switchPills, type Availability } from "@/lib/scannerProblems";
import { NamedLoading } from "./NamedLoading";
import { FixActions } from "@/components/security/FixActions";
import { fixFor } from "@/lib/codeSecurityFixes";

// ScannerSwitches: one row per scanner component with an On/Off switch (Code
// security redesign plan section 4.6, request 6). It replaces the old
// "add security.scan.opengrep under [components]" sentence: a switch runs the
// existing owner-local components preview (POST /api/components/preview), a
// confirm dialog lists exactly what the preview says will happen, and the
// confirm sends POST /api/components/apply with the preview's fingerprint.
// Nothing is previewed or applied on page load, there is no shortcut around
// the confirm, and the server (guard rule R-165 and the components
// self-approval rules) refuses an agent that tries the same routes: these
// switches are for the person at the dashboard.
//
// Each row says whether its scanner can run here when the page knows it
// (availability, from lib/scannerProblems componentAvailability: "Not
// installed", "Install blocked by your organization") in place of the "In
// this build" chip every row used to repeat, and its other pills in plain
// words (lib/scannerProblems switchPills). A reason code a blocked row's
// text ends with is kept out of the sentence, as small secondary text
// (audit P2-6, P3-8).
//
// Working surface: calm register, zero delight elements.

export function ScannerSwitches({
  catalog,
  state,
  drivers,
  availability,
  onChanged,
}: {
  catalog: ApiState<CatalogReport>;
  state: ApiState<ComponentsStateResponse>;
  drivers?: DriverFacts[];
  /** What keeps a scanner component from running here, by component id. */
  availability?: ReadonlyMap<string, Availability>;
  /** Called after a change was applied, so the page re-reads what depends on it. */
  onChanged: () => void;
}) {
  const rows = useMemo(
    () => buildScannerRows(catalog.data, state.data, drivers ?? []),
    [catalog.data, state.data, drivers],
  );
  const names = useMemo(() => new Map((catalog.data?.components ?? []).map((c) => [c.id, c.title])), [catalog.data]);
  const nameOf = (id: string) => names.get(id) ?? id;
  const view = state.data?.view;

  const flow = useComponentSwitch({
    nameOf,
    restartNote: view?.restart_note,
    onChanged: () => {
      state.reload();
      onChanged();
    },
  });
  const { busy, error: err, notice } = flow;

  const loading = (catalog.loading && !catalog.data) || (state.loading && !state.data);
  const error = catalog.error ?? state.error;

  return (
    <Card title="Scanner switches" sub="Turn each scanner on or off. Each change is previewed first and only applied when you confirm.">
      <div className="space-y-3">
        {view?.org_managed ? (
          <Callout tone="info" title="Your organization manages this setting">
            {view.org_name ? `${view.org_name} decides which scanners run on this machine.` : "Your organization decides which scanners run on this machine."} A change is previewed, and anything the organization refuses is listed.
            <FixActions family="switch" code="org_managed" showWords={false} className="mt-1.5" />
          </Callout>
        ) : null}
        {notice ? (
          <p className="m-0 text-[12.5px] text-success" role="status" data-testid="scanner-switch-notice">
            {notice}
          </p>
        ) : null}
        {err ? (
          <p className="m-0 text-[12.5px] text-danger" role="alert" data-testid="scanner-switch-error">
            {err}
          </p>
        ) : null}
        <NamedLoading active={loading} label="Loading scanner settings" slowLine="The component list is still loading." />
        <ChartState
            loading={loading}
            error={error}
            denied={catalog.denied || state.denied}
            deniedPermission={catalog.deniedPermission ?? state.deniedPermission}
            empty={!loading && !error && rows.length === 0}
            emptyHint="This build has no scanner components."
            kind="list"
            height={180}
            onRetry={() => {
              catalog.reload();
              state.reload();
            }}
          >
            <ul className="m-0 list-none divide-y divide-line-1 p-0" data-testid="scanner-switches">
              {rows.map((r) => (
                <SwitchRow key={r.id} row={r} availability={availability?.get(r.id)} busy={busy} onToggle={(next) => void flow.start({ id: r.id, name: r.name, turnOn: next })} />
              ))}
            </ul>
        </ChartState>
      </div>
      {flow.dialog}
    </Card>
  );
}

/** SwitchRow is one scanner: name, one line, state pills (its availability
 *  first when known) and the switch. */
export function SwitchRow({
  row,
  availability,
  busy,
  onToggle,
}: {
  row: ScannerRow;
  availability?: Availability;
  busy: boolean;
  onToggle: (next: boolean) => void;
}) {
  const pills = switchPills(row.pills, availability);
  const why = splitReasonCode(row.whyNot);
  // A link from another page opens the tab at this row (#scanner-<component id>): scroll to it once the rows have rendered.
  const anchor = `scanner-${row.id}`;
  useEffect(() => {
    if (typeof window === "undefined" || window.location.hash !== `#${anchor}`) return;
    const t = window.setTimeout(() => document.getElementById(anchor)?.scrollIntoView?.({ behavior: "smooth", block: "center" }), 400);
    return () => window.clearTimeout(t);
  }, [anchor]);
  return (
    <li id={anchor} className="flex scroll-mt-14 flex-wrap items-start justify-between gap-x-4 gap-y-2 py-3" data-testid="scanner-switch-row" data-component={row.id}>
      <div className="min-w-[14rem] flex-1 space-y-1">
        <div className="text-[13.5px] font-medium text-fg-1">{row.name}</div>
        <p className="m-0 text-[12.5px] text-fg-3">{row.line}</p>
        <div className="flex flex-wrap items-center gap-1.5">
          {pills.map((p) => (
            <Pill key={p.text} variant={p.tone} title={p === pills[0] && availability ? `${row.name} ${availability.why}` : undefined}>
              {p.text}
            </Pill>
          ))}
        </div>
        {why.words && /^[a-z_]+$/.test(why.words) && fixFor("component", why.words) ? (
          <p className="m-0 text-[12px] text-fg-3">
            {/* The row's own "Ask organization" below names the component. */}
            <FixActions family="component" code={why.words} subject={row.name} omit={row.askOrg ? ["ask"] : undefined} />
          </p>
        ) : why.words ? (
          <p className="m-0 text-[12px] text-fg-3">
            {why.words}
            {why.code && <span className="ml-1.5 font-mono text-[11px] text-fg-3">({why.code})</span>}
          </p>
        ) : null}
        {row.askOrg ? (
          <Link className="text-[12px] text-accent" to={componentRequestLink(row.id)} data-testid="scanner-ask-org">
            Ask organization
          </Link>
        ) : null}
      </div>
      {row.switchable ? (
        <Toggle on={row.on} onChange={onToggle} disabled={busy} label={row.on ? "On" : "Off"} ariaLabel={`${row.name}: ${row.on ? "on" : "off"}`} />
      ) : null}
    </li>
  );
}
