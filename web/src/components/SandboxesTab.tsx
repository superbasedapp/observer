// SandboxesTab.tsx is the Terminals > Sandboxes tab: where a sandboxed run
// can go, the connected SandHold node's advisor inside Observer, the
// account's plan in usage-credits words, the App sandbox tokens card and
// the recent sandboxed runs. Ported from the SandHold fork's tab
// (b06469ee2c and the commits after it) onto rel's SandHold card.
//
// Data, and where it comes from (every route owner-local):
//   - This machine: GET /api/terminal/sandbox (the probe the New Terminal
//     dialog reads), local rows only.
//   - The SandHold node: GET /api/terminal/sandbox/sandhold, the local
//     connection record only. Never the key, never a call to the node.
//   - The plan: GET /api/terminal/sandbox/sandhold/plan, and the advisor:
//     GET and POST /api/terminal/sandbox/sandhold/advise, which the daemon
//     answers by calling the node with the connection it keeps. The
//     advisor runs only when the person presses a button here; the plan is
//     read again on its own while the tab is shown. The node's words are
//     shown as served, as text.
//   - Recent runs: GET /api/terminal/sandbox/runs, the run history's
//     isolation evidence and the refusal report's counts.
//   - Apps: rel's App sandbox tokens card (SdkAppSandboxCard,
//     GET /api/sdk/apps), the same card as in Settings.
//
// Money: SandHold sandboxes are paid from SuperBased usage credits, one
// bill. Nothing here shows SandHold's prices, a SandHold plan or a card
// check: the plan box shows the daemon's credits words and links to
// SuperBased's Billing page.
//
// A component of terminals.sandbox (web/compgen SANDBOXES_TAB): a build
// without the sandbox module has no Sandboxes tab at all (Terminals drops
// it from the strip), and a build where the module is installed but off
// shows one notice that turns it on (SandboxesTabOff), never a read that
// waits on a route the SPA skips.

import { useEffect, useRef, useState } from "react";
import { Button, ChartShell, CopyOnClick, ErrorState, InlineLoading, Pill } from "@/components/primitives";
import { ApiError, fetchJSON } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { OPEN_DAEMON_DASHBOARD } from "@/lib/daemonDashboard";
import { useComponentCatalog, useComponentState } from "@/lib/useComponents";
import { SandboxModuleOffCard } from "@/components/SandboxModuleOffCard";
import type { ComponentsView } from "@/lib/componentState";
import { fmtRelative, fmtShortId } from "@/lib/format";
import { backendState } from "@/lib/sandboxIsolation";
import { SandholdAccount } from "@/components/SandholdAccount";
import type { SandboxAvailability, SandboxBackendAvail } from "@/lib/types";
import type { SandholdPlace, SandholdPlan } from "@/lib/sandholdConnect";
import { NodePlace, SandholdConnect } from "@/components/SandholdConnect";
import { SdkAppSandboxCard, appsSandboxSelected } from "@/components/SdkAppSandboxCard";
import {
  adviseBody,
  adviseReady,
  durationText,
  findingsText,
  networkWord,
  nodeError,
  PLAN_AUTO_QUERY,
  PLAN_REFRESH_MS,
  placesGroups,
  planAutoOn,
  planAutoRefusal,
  planAutoResets,
  planAutoStops,
  planRefreshDue,
  planRefusedSince,
  runIsolationWords,
  statusText,
  classWord,
  tierTitle,
  type AdviseAnswers,
  type AdviseQuestion,
  type SandboxRun,
  type SandboxesTabShape,
} from "@/lib/sandboxesTab";

/** The node's advice (POST /v1/advise, in its words). */
export type SandholdAdvice = {
  isolation: string;
  isolationMeans?: string;
  network: string;
  runsOn?: string;
  command?: string;
  why?: { about: string; choice: string; because: string }[];
  limits?: string[];
  notes?: string[];
};

const CONNECT_COMMAND = "observer sandbox connect <node-url>";
const ORG_COMMAND = "observer sandbox connect --org";
/** An org connection's money line (sandhold.OrgBillingLine). */
const ORG_BILLING_TEXT = "Your organization's SandHold use is billed to your organization, never to your own usage credits.";
const ADVISE = "/api/terminal/sandbox/sandhold/advise";
const PLAN = "/api/terminal/sandbox/sandhold/plan";

function Chip({ children, title }: { children: React.ReactNode; title?: string }) {
  return (
    <span className="rounded-1 border border-line-2 bg-bg-2 px-2 py-0.5 text-[12px] text-fg-1" title={title}>
      {children}
    </span>
  );
}

function Command({ text }: { text: string }) {
  return (
    <CopyOnClick value={text} title="Copy the command" ariaLabel={`Copy: ${text}`}>
      <code className="block break-all rounded-1 border border-line-1 bg-bg-0 px-2 py-1.5 font-mono text-[12px] text-fg-1">
        {text}
      </code>
    </CopyOnClick>
  );
}

function dateText(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

/** billingHref is the Billing page link, only when it is an https address. */
function billingHref(page: string | undefined): string {
  return page && page.startsWith("https://") ? page : "";
}

// ---------- Places ----------

const STATE_TEXT: Record<string, string> = {
  available: "ready",
  not_enabled: "not enabled",
  needs_module: "module not installed",
  unavailable: "not available",
};

/** LocalPlaces is this machine's backends (not the remote rows). */
export function LocalPlaces({ probe }: { probe: SandboxAvailability | null }) {
  if (!probe) return <p className="text-fg-3">The sandbox probe has not answered.</p>;
  const rows = (probe.backends ?? []).filter(
    (b: SandboxBackendAvail) => b.location !== "remote" && b.maturity !== "planned",
  );
  if (rows.length === 0) {
    return <p className="text-fg-3">{probe.reason || "No sandbox backend is offered on this machine."}</p>;
  }
  // Only what applies to this machine is listed in the open; rows that wait
  // for a module, and rows for another platform, are folded.
  const groups = placesGroups(rows, (b) => backendState(b).state);
  return (
    <div className="space-y-2">
      {groups.here.length > 0 ? (
        <BackendList rows={groups.here} label="This machine's sandbox backends" />
      ) : (
        <p className="text-fg-3">No sandbox backend runs here yet.</p>
      )}
      {groups.needsModule.length > 0 && (
        <details data-group="needs-module">
          <summary className="cursor-pointer text-[12px] text-fg-3">
            Need a module installed ({groups.needsModule.length})
          </summary>
          <div className="mt-2">
            <BackendList rows={groups.needsModule} label="Backends that need a module installed" />
          </div>
        </details>
      )}
      {groups.other.length > 0 && (
        <details data-group="other-platforms">
          <summary className="cursor-pointer text-[12px] text-fg-3">Other platforms ({groups.other.length})</summary>
          <div className="mt-2">
            <BackendList rows={groups.other} label="Backends for other platforms" />
          </div>
        </details>
      )}
    </div>
  );
}

/** BackendList lists this machine's backends with their class, maturity and state. */
function BackendList({ rows, label }: { rows: SandboxBackendAvail[]; label: string }) {
  return (
    <ul className="space-y-2" aria-label={label}>
      {rows.map((b) => {
        const st = backendState(b);
        // This machine's backends read in Observer's own class words, not
        // SandHold's tiers (those are for the node's targets).
        const cls = classWord(b.class);
        return (
          <li key={b.id} className="space-y-1" data-backend={b.id}>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-medium text-fg-1">{b.label}</span>
              {cls && <Chip title={`Observer class: ${b.class}`}>{cls}</Chip>}
              <Pill variant={b.beta ? "warn" : "neutral"} title={b.verification || undefined}>
                {b.beta ? "beta" : "proven"}
              </Pill>
              <Pill variant={st.state === "available" ? "success" : "neutral"}>{STATE_TEXT[st.state] ?? st.state}</Pill>
            </div>
            {st.state !== "available" && st.reason && <p className="text-[11px] text-fg-3">{st.reason}</p>}
          </li>
        );
      })}
    </ul>
  );
}

/**
 * CreditsLine is how SandHold sandboxes are paid, while no plan has been
 * read: SuperBased's usage credits, with the Billing page.
 */
export function CreditsLine({ credits, billingPage }: { credits?: string; billingPage?: string }) {
  if (!credits) return null;
  const href = billingHref(billingPage);
  return (
    <p className="text-[11px] text-fg-3" data-credits>
      {credits}
      {href && (
        <>
          {" "}
          <a className="text-accent hover:underline" href={href} target="_blank" rel="noreferrer noopener">
            Billing page
          </a>
        </>
      )}
    </p>
  );
}

/**
 * PlanView is where the connected account stands, in usage-credits words:
 * the credits terms, the grant, its limits, and what to do about a card on
 * SuperBased's Billing page.
 */
export function PlanView({
  plan,
  onRefresh,
  busy,
  viaOrg,
}: {
  plan: SandholdPlan;
  onRefresh?: () => void;
  busy?: boolean;
  /** An org connection: the organization's billing line and the limits
   *  only, never a personal grant, card or Billing page. */
  viaOrg?: boolean;
}) {
  if (viaOrg || plan.org) {
    // The organization's line, the node's own charges line (it does not
    // bill, or only simulates charges) and the limits: never plan.credits,
    // so a key connection's usage-credits terms cannot show here.
    return (
      <div className="space-y-1 rounded-2 border border-line-2 p-2" aria-label="Your organization's SandHold use" data-org-plan>
        <p className="text-fg-1">{ORG_BILLING_TEXT}</p>
        {plan.org && plan.charges && <p className="text-[11px] text-fg-2">{plan.charges}</p>}
        {plan.limits && <p className="text-[11px] text-fg-3">{plan.limits}</p>}
      </div>
    );
  }
  const href = billingHref(plan.billing_page);
  return (
    <div
      className={"space-y-1 rounded-2 border p-2 " + (plan.card_needed ? "border-warn" : "border-line-2")}
      aria-label="Your sandbox credits"
      data-grant={plan.grant ?? ""}
    >
      <p className="text-fg-1">{plan.credits}</p>
      {plan.grant_line && <p className="text-[11px] text-fg-2">{plan.grant_line}</p>}
      {plan.limits && <p className="text-[11px] text-fg-3">{plan.limits}</p>}
      {plan.card_line && (
        <p className={"text-[11px] " + (plan.card_needed ? "text-warn" : "text-fg-3")}>{plan.card_line}</p>
      )}
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-fg-3">
        {href && !plan.billing_off && (
          <a className="text-accent hover:underline" href={href} target="_blank" rel="noreferrer noopener">
            Billing page
          </a>
        )}
        {plan.checked_at && <span>As of {dateText(plan.checked_at)}.</span>}
        {onRefresh && (
          <button
            type="button"
            className="text-accent hover:underline disabled:opacity-50"
            onClick={onRefresh}
            disabled={busy}
          >
            {busy ? "Asking the node" : "Refresh"}
          </button>
        )}
      </div>
    </div>
  );
}

/**
 * NodeCard is the SandHold node column: rel's NodePlace and Connect buttons,
 * with the plan box (or the credits terms while none was read).
 */
export function NodeCard({
  place,
  missing,
  missingInBuild,
  plan,
  onRefreshPlan,
  planBusy,
  onChanged,
}: {
  place: SandholdPlace | null;
  /** The SandHold routes answered 404: not in this build, or (the
   *  standalone `observer dashboard`) not served by this process. */
  missing?: boolean;
  missingInBuild?: boolean;
  plan?: SandholdPlan | null;
  onRefreshPlan?: () => void;
  planBusy?: boolean;
  /** Called once Connect or Disconnect changed the connection. */
  onChanged?: () => void;
}) {
  if (missing) {
    return (
      <p className="text-fg-3">
        {missingInBuild
          ? "SandHold is not part of this build."
          : `SandHold unavailable - this dashboard runs without the SandHold service. ${OPEN_DAEMON_DASHBOARD}`}
      </p>
    );
  }
  if (!place) return <p className="text-fg-3">Reading the connection.</p>;
  // An org connection's SandHold use is the organization's: its line only,
  // never the usage-credits terms, a card or the Billing page, and no
  // plan read (release lead ruling, v1.49.1 round 2).
  const viaOrg = place.via === "org";
  const shown = plan ?? place.plan ?? null;
  return (
    <div className="space-y-2">
      <NodePlace place={place} />
      {place.connected && !place.problem && viaOrg && (
        shown ? <PlanView plan={shown} viaOrg /> : <CreditsLine credits={ORG_BILLING_TEXT} />
      )}
      {place.connected && !place.problem && !viaOrg && shown && (
        <PlanView plan={shown} onRefresh={onRefreshPlan} busy={planBusy} />
      )}
      {place.connected && !place.problem && !viaOrg && !shown && (
        <div className="space-y-1">
          <CreditsLine credits={place.credits} billingPage={place.billing_page} />
          {onRefreshPlan && (
            <Button size="sm" variant="secondary" onClick={onRefreshPlan} disabled={planBusy}>
              {planBusy ? "Asking the node" : "Read where your account stands"}
            </Button>
          )}
        </div>
      )}
      {!place.connected && <CreditsLine credits={place.credits} billingPage={place.billing_page} />}
      {place.connected && !place.component_active && (
        <p className="text-[11px] text-warn">
          Runs cannot go there yet: turn on SandHold sandboxes in Settings &gt; Components, then add sandhold to the
          enabled backends.
        </p>
      )}
      <SandholdConnect place={place.problem ? { ...place, connected: false } : place} onChanged={onChanged} />
    </div>
  );
}

/**
 * ConnectPlace is the command-line form of the card's buttons, for a person
 * who works in a terminal (the buttons do the same).
 */
export function ConnectPlace() {
  return (
    <div className="space-y-2">
      <p className="text-fg-2">The SandHold node card&apos;s buttons do this from here. The same, on this machine&apos;s command line:</p>
      <Command text={CONNECT_COMMAND} />
      <p className="text-[11px] text-fg-3">As a member of your Observer org (no key kept):</p>
      <Command text={ORG_COMMAND} />
    </div>
  );
}

export function PlacesView({
  probe,
  place,
  placeMissing,
  placeMissingInBuild,
  plan,
  onRefreshPlan,
  planBusy,
  onPlaceChanged,
}: {
  probe: SandboxAvailability | null;
  place: SandholdPlace | null;
  placeMissing?: boolean;
  placeMissingInBuild?: boolean;
  plan?: SandholdPlan | null;
  onRefreshPlan?: () => void;
  planBusy?: boolean;
  onPlaceChanged?: () => void;
}) {
  return (
    <section aria-label="Where runs can go" className="grid gap-3 md:grid-cols-3">
      <ChartShell title="This machine" sub="Sandbox backends here">
        <LocalPlaces probe={probe} />
      </ChartShell>
      <ChartShell title="SandHold node" sub="A node you connected, and its isolation tiers">
        <NodeCard
          place={place}
          missing={placeMissing}
          missingInBuild={placeMissingInBuild}
          plan={plan}
          onRefreshPlan={onRefreshPlan}
          planBusy={planBusy}
          onChanged={onPlaceChanged}
        />
      </ChartShell>
      <ChartShell title="From the command line" sub="The same, in a terminal">
        <ConnectPlace />
      </ChartShell>
    </section>
  );
}

// ---------- Advisor ----------

function ChoiceButton({
  pressed,
  onClick,
  children,
  title,
}: {
  pressed: boolean;
  onClick: () => void;
  children: React.ReactNode;
  title?: string;
}) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      title={title}
      onClick={onClick}
      className={
        "rounded-2 border px-2.5 py-1.5 text-left text-[12px] " +
        (pressed ? "border-accent bg-accent-soft text-fg-1" : "border-line-2 text-fg-2 hover:bg-bg-3")
      }
    >
      {children}
    </button>
  );
}

export type AdvisorViewProps = {
  place: SandholdPlace | null;
  questions: AdviseQuestion[] | null;
  answers: AdviseAnswers;
  extraHosts: string;
  advice: SandholdAdvice | null;
  busy: string;
  err: { error: string; fix?: string } | null;
  onAsk: () => void;
  onAnswer: (a: AdviseAnswers) => void;
  onExtraHosts: (v: string) => void;
  onAdvise: () => void;
  /** Called once Connect changed the connection. */
  onPlaceChanged?: () => void;
};

/** AdviceView is the node's advice, in its words. */
export function AdviceView({ advice }: { advice: SandholdAdvice }) {
  return (
    <div className="space-y-2 rounded-2 border border-line-2 bg-bg-1 p-3" data-advice={advice.isolation}>
      <p className="font-medium text-fg-1">
        Advised: {tierTitle(advice.isolation)}, network {networkWord(advice.network)}
        {advice.isolationMeans && <span className="font-normal text-fg-2"> ({advice.isolationMeans})</span>}
      </p>
      {(advice.why ?? []).length > 0 && (
        <ul className="space-y-1 text-[12px]">
          {(advice.why ?? []).map((w) => (
            <li key={w.about}>
              <span className="text-fg-1">{w.choice}.</span> <span className="text-fg-2">{w.because}</span>
            </li>
          ))}
        </ul>
      )}
      {(advice.limits ?? []).length > 0 && (
        <div className="text-[12px]">
          <span className="text-fg-3">What it gives up: </span>
          <span className="text-fg-2">{(advice.limits ?? []).join("; ")}</span>
        </div>
      )}
      {(advice.notes ?? []).map((n) => (
        <p key={n} className="text-[11px] text-fg-3">
          {n}
        </p>
      ))}
      {advice.command && (
        <div className="space-y-1" data-node-command>
          <span className="text-[11px] text-fg-3">
            The node&apos;s own command for it, in SandHold&apos;s CLI (not part of Observer; shown as the node sent it):
          </span>
          <code className="block break-all rounded-1 border border-line-1 bg-bg-0 px-2 py-1.5 font-mono text-[12px] text-fg-2">
            {advice.command}
          </code>
        </div>
      )}
      <p className="text-[11px] text-fg-3">
        The node gives this advice, so it reads the same in the SandHold portal and its command line.
      </p>
    </div>
  );
}

/** nodeCallNote says what pressing the button sends, and where. */
function nodeCallNote(place: SandholdPlace): string {
  const how = place.via === "org" ? "with a short-lived token from your org" : "with the key this machine keeps";
  return `The daemon asks ${place.node ?? "the node"} ${how}; nothing is sent until you press.`;
}

export function AdvisorView(p: AdvisorViewProps) {
  const { place, questions, answers, advice, busy, err } = p;
  if (!place?.connected || place.problem) {
    return (
      <div className="space-y-2">
        <p className="text-fg-2">Connect a SandHold node to ask it which isolation and network fit a run.</p>
        {place && !place.problem && <SandholdConnect place={place} onChanged={p.onPlaceChanged} compact />}
      </div>
    );
  }
  const byId = (id: string) => questions?.find((q) => q.id === id);
  const runs = byId("runs");
  const trust = byId("trust");
  const reach = byId("reach");
  return (
    <div className="space-y-3">
      {!questions && (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={p.onAsk} disabled={busy !== ""}>
            {busy === "ask" ? "Asking the node" : "Ask the node its questions"}
          </Button>
          <span className="text-[11px] text-fg-3">{nodeCallNote(place)}</span>
        </div>
      )}
      {err && (
        <p className="text-[12px] text-warn" role="alert">
          {err.error}
          {err.fix && <span className="text-fg-3"> To fix: {err.fix}</span>}
        </p>
      )}
      {questions && (
        <div className="grid gap-3 lg:grid-cols-3">
          {runs && (
            <fieldset className="space-y-1.5">
              <legend className="mb-1 text-fg-2">1. {runs.ask}</legend>
              <div className="flex flex-wrap gap-1.5">
                {runs.choices.map((c) => (
                  <ChoiceButton
                    key={c.id}
                    pressed={answers.runs === c.id}
                    title={c.means}
                    onClick={() => p.onAnswer({ ...answers, runs: c.id })}
                  >
                    {c.label}
                  </ChoiceButton>
                ))}
              </div>
            </fieldset>
          )}
          {trust && (
            <fieldset className="space-y-1.5">
              <legend className="mb-1 text-fg-2">2. {trust.ask}</legend>
              <div className="flex flex-wrap gap-1.5">
                {trust.choices.map((c) => (
                  <ChoiceButton
                    key={c.id}
                    pressed={answers.trust === c.id}
                    title={c.means}
                    onClick={() => p.onAnswer({ ...answers, trust: c.id })}
                  >
                    {c.label}
                  </ChoiceButton>
                ))}
              </div>
            </fieldset>
          )}
          {reach && (
            <fieldset className="space-y-1.5">
              <legend className="mb-1 text-fg-2">3. {reach.ask}</legend>
              <div className="flex flex-wrap gap-1.5">
                {reach.choices.map((c) => {
                  const on = answers.reach.includes(c.id);
                  return (
                    <ChoiceButton
                      key={c.id}
                      pressed={on}
                      title={(c.hosts ?? []).join(", ") || c.means}
                      onClick={() =>
                        p.onAnswer({
                          ...answers,
                          reach: on ? answers.reach.filter((x) => x !== c.id) : [...answers.reach, c.id],
                        })
                      }
                    >
                      {c.label}
                    </ChoiceButton>
                  );
                })}
              </div>
              <label className="block space-y-1 text-[11px] text-fg-3">
                <span>Other hosts (space or comma separated)</span>
                <input
                  type="text"
                  value={p.extraHosts}
                  onChange={(e) => p.onExtraHosts(e.target.value)}
                  placeholder="api.example.com"
                  className="w-full rounded-1 border border-line-2 bg-bg-0 px-2 py-1 font-mono text-[12px] text-fg-1"
                />
              </label>
            </fieldset>
          )}
        </div>
      )}
      {questions && (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="primary" onClick={p.onAdvise} disabled={busy !== "" || !adviseReady(answers)}>
            {busy === "advise" ? "Asking the node" : "Get the node's advice"}
          </Button>
          {!adviseReady(answers) && <span className="text-[11px] text-fg-3">Answer the first two questions.</span>}
        </div>
      )}
      {advice && <AdviceView advice={advice} />}
    </div>
  );
}

// ---------- Apps ----------

/**
 * AppsView is rel's App sandbox tokens card (the same as in Settings), or
 * a line saying how to turn app sandboxes on.
 */
export function AppsView({ view }: { view: ComponentsView | undefined }) {
  if (!appsSandboxSelected(view)) {
    return (
      <p className="text-fg-3">
        App sandboxes are off. Turn on SDK app sandboxes (beta) in Settings &gt; Components to let an app on this machine
        run code in a sandbox through the SDK, with a token you mint here.
      </p>
    );
  }
  return <SdkAppSandboxCard view={view} />;
}

// ---------- Recent runs ----------

function whereText(r: SandboxRun): string {
  if (r.backend === "sandhold") return "SandHold node";
  return r.backend ? `This machine (${r.backend})` : "This machine";
}

export function RunsView({ runs }: { runs: SandboxRun[] }) {
  if (runs.length === 0) {
    return (
      <p className="text-fg-3">No sandboxed runs yet. Choose an isolation in the New Terminal dialog to start one.</p>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] border-collapse text-[12px]">
        <thead>
          <tr className="text-left text-fg-3">
            {["Run", "Where", "Isolation", "Network", "Status", "Duration", "Findings"].map((h) => (
              <th key={h} scope="col" className="border-b border-line-2 px-2 py-1.5 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {runs.map((r) => {
            const found = findingsText(r);
            const iso = runIsolationWords(r);
            return (
              <tr key={r.run_id} data-run={r.run_id} className="border-b border-line-1">
                <td className="px-2 py-1.5">
                  <span className="text-fg-1">{r.tool}</span>{" "}
                  <span className="font-mono text-fg-3" title={r.run_id}>
                    {fmtShortId(r.run_id)}
                  </span>
                  <span className="block text-[11px] text-fg-3">{fmtRelative(r.launched_at)}</span>
                </td>
                <td className="px-2 py-1.5 text-fg-2">{whereText(r)}</td>
                <td className="px-2 py-1.5 text-fg-2" title={iso.title}>
                  {iso.isolation}
                </td>
                <td className="px-2 py-1.5 text-fg-2">{iso.network}</td>
                <td className="px-2 py-1.5 text-fg-2">{statusText(r)}</td>
                <td className="px-2 py-1.5 text-fg-2">{durationText(r.duration_seconds)}</td>
                <td className={"px-2 py-1.5 " + (found ? "text-warn" : "")}>{found}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ---------- The tab ----------

/** The tab's words when the Sandboxes and VMs module is off or blocked. */
const MODULE_OFF_TEXT =
  "Sandboxes and VMs is installed but turned off on this machine, so this tab has nothing to show yet. Turn it on here; the tab then shows where a sandboxed run can go, the SandHold node's advice, app sandbox tokens and the recent sandboxed runs.";
const MODULE_BLOCKED_TEXT =
  "Sandboxes and VMs is blocked on this machine, so this tab has nothing to show. Settings > Components says why.";

/**
 * SandboxesTabOff is the tab while the module is installed but off, or
 * blocked: one notice with the one-click turn-on (SBXD-9) and the link to
 * Settings > Components, and no read that would wait on a skipped route.
 */
export function SandboxesTabOff({
  blocked,
  onTurnedOn,
  restartClass,
}: {
  blocked: boolean;
  onTurnedOn?: () => void;
  restartClass?: Record<string, string | undefined>;
}) {
  return (
    <SandboxModuleOffCard
      blocked={blocked}
      state={blocked ? "blocked" : "available"}
      title="Sandboxes"
      sub="Where a sandboxed run can go, and what ran"
      offText={MODULE_OFF_TEXT}
      blockedText={MODULE_BLOCKED_TEXT}
      onTurnedOn={onTurnedOn}
      restartClass={restartClass}
    />
  );
}

/** SandboxesTabModuleOff wires SandboxesTabOff to the component reads. */
function SandboxesTabModuleOff({ blocked }: { blocked: boolean }) {
  const components = useComponentState();
  const catalog = useComponentCatalog();
  const restartClass: Record<string, string | undefined> = Object.fromEntries(
    (catalog.data?.components ?? []).map((c) => [c.id, c.restart_class]),
  );
  return <SandboxesTabOff blocked={blocked} restartClass={restartClass} onTurnedOn={() => components.reload()} />;
}

/**
 * SandboxesTab is Terminals > Sandboxes. shape comes from the page
 * (lib/sandboxesTab sandboxesTabShape): the tab's reads run only when the
 * module is on; off or blocked shows one notice; pending shows nothing.
 */
export function SandboxesTab({ shape = "on" }: { shape?: SandboxesTabShape }) {
  if (shape === "hidden" || shape === "pending") return null;
  if (shape === "off" || shape === "blocked") return <SandboxesTabModuleOff blocked={shape === "blocked"} />;
  if (shape === "unread") {
    return (
      <div className="space-y-4">
        <UnreadNote />
        <SandboxesTabOn />
      </div>
    );
  }
  return <SandboxesTabOn />;
}

/** UNREAD_TEXT is what the tab says when the sandbox module's state could not be read. */
export const UNREAD_TEXT =
  "Whether the sandbox module is on could not be read, so this tab is shown as if it were. If the module is off, the reads below fail; Settings > Components says how it stands.";

/** UnreadNote is the tab's line when it fails open. */
export function UnreadNote() {
  return (
    <p className="text-[12px] text-warn" role="status" data-unread>
      {UNREAD_TEXT}
    </p>
  );
}

/**
 * autoPlanRead is one plan read the tab makes on its own (with
 * PLAN_AUTO_QUERY): the plan it read, and whether the reads stop, because
 * the daemon refused it as an org connection's or the plan is an org
 * connection's (the connection changed under the open tab). Any other
 * failure keeps the last plan and the reads, with no error box, since
 * nobody asked.
 */
export async function autoPlanRead(
  fetchPlan: () => Promise<{ plan?: SandholdPlan | null }>,
): Promise<{ plan: SandholdPlan | null; stop: boolean }> {
  try {
    const r = await fetchPlan();
    return { plan: r.plan ?? null, stop: planAutoStops(r) };
  } catch (e) {
    return { plan: null, stop: e instanceof ApiError && planAutoStops(planAutoRefusal(e.body)) };
  }
}

function SandboxesTabOn() {
  const probe = useApi<SandboxAvailability>("/api/terminal/sandbox");
  const place = useApi<SandholdPlace>("/api/terminal/sandbox/sandhold");
  const components = useComponentState();
  const runs = useApi<{ runs: SandboxRun[] }>("/api/terminal/sandbox/runs", undefined, [], { refreshMs: 30_000 });
  const placeMissing = place.error instanceof ApiError && place.error.status === 404;
  // The 404 is "not in this build" only when the component state says the
  // SandHold row is absent; else this process does not serve the card (the
  // standalone `observer dashboard`, whose routes `observer start` adds).
  const placeMissingInBuild =
    components.data?.view?.components.find((c) => c.id === "terminals.sandbox.sandhold")?.state === "absent";

  const [questions, setQuestions] = useState<AdviseQuestion[] | null>(null);
  const [answers, setAnswers] = useState<AdviseAnswers>({ runs: "", trust: "", reach: [] });
  const [extraHosts, setExtraHosts] = useState("");
  const [advice, setAdvice] = useState<SandholdAdvice | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState<{ error: string; fix?: string } | null>(null);
  const [plan, setPlan] = useState<SandholdPlan | null>(null);

  function failed(e: unknown) {
    setErr(e instanceof ApiError ? nodeError(e.body) : { error: e instanceof Error ? e.message : String(e) });
  }

  const token = place.data?.confirm_token ?? "";
  const connected = !!place.data?.connected && !place.data?.problem;

  // refreshPlan reads the plan from the node: the Refresh button (which
  // turns the automatic reads back on), or on its own (quiet: marked
  // automatic with PLAN_AUTO_QUERY, no busy label; autoPlanRead). An
  // automatic read the daemon refuses as an org connection's, or that
  // answers an org plan, stops the reads and reads the place again.
  const planAskedAt = useRef(0);
  const [autoStopped, setAutoStopped] = useState(false);
  const reloadPlace = place.reload;
  async function refreshPlan(quiet = false) {
    if (!token) return;
    planAskedAt.current = Date.now();
    const headers = { "X-Observer-Confirm": token };
    if (quiet) {
      const r = await autoPlanRead(() => fetchJSON<{ plan?: SandholdPlan | null }>(PLAN, PLAN_AUTO_QUERY, { headers }));
      if (r.stop) {
        setAutoStopped(true);
        setPlan(r.plan?.org ? r.plan : null);
        reloadPlace();
      } else if (r.plan) {
        setPlan(r.plan);
      }
      return;
    }
    setBusy("plan");
    setErr(null);
    try {
      const r = await fetchJSON<{ plan?: SandholdPlan | null }>(PLAN, undefined, { headers });
      if (r.plan) setPlan(r.plan);
      setAutoStopped(false);
    } catch (e) {
      failed(e);
    } finally {
      setBusy("");
    }
  }

  // The plan box reads the node again on its own: when the tab is shown or
  // the window regains focus, every few minutes while it stays visible, and
  // after a launch the node refused, so it never waits for Refresh. Only
  // once the person turned it on by reading the plan: a key connection's
  // plan is on record from the sign-in (connect reads it) or from "Read
  // where your account stands". Never for an org connection, whose use is
  // the organization's, and not after an automatic read was stopped
  // (planAutoOn): the daemon refuses an org record's automatic read too.
  // A stop an org connection caused holds only while the connection is the
  // organization's: once the place reads again as a key connection (the
  // person reconnected with a key in this open tab), the reads come back on
  // without Refresh, and an org plan the tab still holds is dropped, since
  // it is not this connection's (planAutoResets).
  useEffect(() => {
    if (!planAutoResets(place.data)) return;
    setAutoStopped(false);
    setPlan((p) => (p?.org ? null : p));
  }, [place.data]);
  const refreshPlanRef = useRef(refreshPlan);
  refreshPlanRef.current = refreshPlan;
  const reloadRuns = runs.reload;
  const canAutoPlan = planAutoOn({
    connected,
    via: place.data?.via,
    hasPlan: !!(plan ?? place.data?.plan),
    token,
    stopped: autoStopped,
  });
  useEffect(() => {
    if (!canAutoPlan) return;
    const tick = () => {
      if (!planRefreshDue(planAskedAt.current, Date.now(), document.visibilityState === "visible")) return;
      void refreshPlanRef.current(true);
      reloadRuns();
    };
    tick();
    const id = window.setInterval(tick, PLAN_REFRESH_MS);
    document.addEventListener("visibilitychange", tick);
    window.addEventListener("focus", tick);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", tick);
      window.removeEventListener("focus", tick);
    };
  }, [canAutoPlan, reloadRuns]);
  const planCheckedAt = (plan ?? place.data?.plan)?.checked_at;
  const runList = runs.data?.runs;
  useEffect(() => {
    if (!canAutoPlan || !runList || !planRefusedSince(runList, planCheckedAt)) return;
    if (!planRefreshDue(planAskedAt.current, Date.now(), true)) return;
    void refreshPlanRef.current(true);
  }, [canAutoPlan, runList, planCheckedAt]);

  async function ask() {
    if (!token) return;
    setBusy("ask");
    setErr(null);
    try {
      const r = await fetchJSON<{ questions: AdviseQuestion[] }>(ADVISE, undefined, {
        headers: { "X-Observer-Confirm": token },
      });
      setQuestions(r.questions ?? []);
    } catch (e) {
      failed(e);
    } finally {
      setBusy("");
    }
  }

  async function adviseNow() {
    if (!token) return;
    setBusy("advise");
    setErr(null);
    setAdvice(null);
    try {
      const r = await fetchJSON<{ advice: SandholdAdvice }>(ADVISE, undefined, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Observer-Confirm": token },
        body: JSON.stringify(adviseBody(answers, extraHosts)),
      });
      setAdvice(r.advice);
    } catch (e) {
      failed(e);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="space-y-4">
      {probe.loading && !probe.data ? (
        <InlineLoading label="Reading the sandbox backends" />
      ) : (
        <PlacesView
          probe={probe.data}
          place={place.data}
          placeMissing={placeMissing}
          placeMissingInBuild={placeMissingInBuild}
          plan={plan}
          onRefreshPlan={connected && token && place.data?.via !== "org" ? () => void refreshPlan() : undefined}
          planBusy={busy === "plan"}
          onPlaceChanged={place.reload}
        />
      )}
      {!placeMissing && (
        <ChartShell title="Ask the node" sub="Three questions, answered by the connected SandHold node">
          <AdvisorView
            place={place.data}
            questions={questions}
            answers={answers}
            extraHosts={extraHosts}
            advice={advice}
            busy={busy}
            err={err}
            onAsk={() => void ask()}
            onAnswer={(a) => {
              setAnswers(a);
              setAdvice(null);
            }}
            onExtraHosts={(v) => {
              setExtraHosts(v);
              setAdvice(null);
            }}
            onAdvise={() => void adviseNow()}
            onPlaceChanged={place.reload}
          />
        </ChartShell>
      )}
      {!placeMissing && place.data?.connected && (
        <ChartShell title="Account" sub="Who the node sees for this machine, and API keys for the SDKs">
          <SandholdAccount />
        </ChartShell>
      )}
      <ChartShell title="Apps" sub="Apps on this machine that run code in a sandbox through the SDK; a person mints each app's token">
        <AppsView view={components.data?.view} />
      </ChartShell>
      <ChartShell title="Recent sandboxed runs" sub="What each run was launched in, and what Observer recorded while it ran">
        {runs.error && !runs.data ? (
          <ErrorState title="The run history is not available" error={runs.error} />
        ) : runs.loading && !runs.data ? (
          <InlineLoading label="Reading the run history" />
        ) : (
          <RunsView runs={runs.data?.runs ?? []} />
        )}
      </ChartShell>
    </div>
  );
}
