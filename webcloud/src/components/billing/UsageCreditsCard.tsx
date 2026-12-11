// UsageCreditsCard - the Billing page's "Usage credits" panel
// (docs/credits-billing.md "Portal"): the balance and the free credit left,
// the free-credit grants, usage by product and month, the card on file and
// the monthly pay-as-you-go spend cap. Paddle is the merchant of record: a
// card or a top-up opens Paddle's own checkout for a transaction the server
// made (no card data is ever entered here). On a local, simulated service
// the session's own page is opened instead. The rules are
// lib/creditsModel.ts; this file renders and wires the three calls.

import { useState } from "react";
import { CreditCard, Coins, Gauge } from "lucide-react";
import { Card } from "@shared/primitives/Card";
import { StatCard } from "@shared/primitives/StatCard";
import { Pill } from "@shared/primitives/Pill";
import { Button } from "@shared/primitives/Button";
import { Input } from "@shared/primitives/Input";
import { Callout } from "@shared/primitives/Callout";
import type { CreditsSession, CreditsView } from "../../api";
import {
  TOPUP_CHOICES,
  autoTopUpOffLine,
  capHelp,
  capLine,
  cardLine,
  checkoutFailure,
  creditLeftLine,
  grantLabel,
  monthLabel,
  parseCapDollars,
  usageByMonth,
  usd,
} from "../../lib/creditsModel";

export type UsageCreditsCardProps = {
  view: CreditsView;
  /** Sets the cap (cents); resolves with the new view. */
  onSetCap?: (cents: number) => Promise<unknown>;
  /** Turns auto top-up on again after a declined one turned it off. */
  onAutoTopUpOn?: () => Promise<unknown>;
  /** Opens a card (0) or top-up session. */
  onSession?: (purpose: "card" | "topup", cents: number) => Promise<CreditsSession>;
  /** Opens a session's checkout (Paddle.js, or the simulated page);
   *  rejects when it cannot, and the panel shows why. */
  onOpenCheckout?: (s: CreditsSession) => Promise<void>;
};

// freeCreditRule is the one line on what free credit an account gets.
function freeCreditRule(view: CreditsView): string {
  const cents = (kind: string) => view.grantRules.find((r) => r.kind === kind)?.cents ?? 0;
  return `${usd(cents("starter"))} with no card, ${usd(cents("verified"))} in all once a card is on file`;
}

export function UsageCreditsCard({ view, onSetCap, onAutoTopUpOn, onSession, onOpenCheckout }: UsageCreditsCardProps) {
  const [cap, setCap] = useState(String(Math.round(view.capCents / 100)));
  const [capError, setCapError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const months = usageByMonth(view.usage);
  const grantTotal = view.grants.reduce((n, g) => n + g.cents, 0);
  const cardOn = view.card.status === "on_file" && view.card.chargeable;

  async function run(key: string, fn: () => Promise<unknown>) {
    setBusy(key);
    setFailure(null);
    try {
      await fn();
    } catch (err) {
      setFailure(err instanceof Error ? err.message : "That did not work. Try again.");
    } finally {
      setBusy(null);
    }
  }

  function saveCap() {
    const p = parseCapDollars(cap, view.maxCapCents);
    if (p.error !== undefined) {
      setCapError(p.error);
      return;
    }
    setCapError(null);
    if (onSetCap) void run("cap", () => onSetCap(p.cents));
  }

  function session(purpose: "card" | "topup", cents: number) {
    if (!onSession) return;
    void run(purpose + cents, async () => {
      const s = await onSession(purpose, cents);
      try {
        await onOpenCheckout?.(s);
      } catch (err) {
        throw new Error(checkoutFailure(err));
      }
    });
  }

  return (
    <Card
      title="Usage credits"
      icon={Coins}
      sub="One balance for metered usage, such as SandHold sandboxes. Free credit is used first; past it, usage is billed monthly to your card, up to your cap."
      actions={
        <div className="flex items-center gap-2">
          {view.provider.simulated && <Pill variant="warn">Simulated: nothing is charged</Pill>}
          {!view.provider.simulated && view.provider.testMode && <Pill variant="warn">Test mode</Pill>}
          <Pill variant={view.mayCreate ? "success" : "danger"}>{view.mayCreate ? "Usage allowed" : "Usage stopped"}</Pill>
        </div>
      }
    >
      <div className="flex flex-col gap-4">
        {!view.mayCreate && view.reason && (
          <Callout tone="warn" title="Usage is stopped">
            {view.reason}
          </Callout>
        )}
        {failure && <Callout tone="danger">{failure}</Callout>}
        {view.autoTopUpOff && (
          <Callout tone="warn" title="Auto top-up is off">
            <span className="flex flex-wrap items-center justify-between gap-2">
              <span>{autoTopUpOffLine(view.autoTopUpOff)}</span>
              <Button
                size="sm"
                variant="secondary"
                loading={busy === "autotopup"}
                disabled={busy !== null || !onAutoTopUpOn}
                onClick={() => {
                  if (onAutoTopUpOn) void run("autotopup", onAutoTopUpOn);
                }}
              >
                Turn auto top-up on
              </Button>
            </span>
          </Callout>
        )}

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <StatCard
            label="Credit left"
            icon={<Coins size={14} aria-hidden />}
            value={usd(view.creditLeftCents)}
            sub={creditLeftLine(view.balanceCents, view.openUsageCents)}
          />
          <StatCard
            label="Pay as you go this month"
            icon={<Gauge size={14} aria-hidden />}
            value={usd(view.monthPaygCents)}
            sub={capLine(view.capCents)}
            warn={view.capCents > 0 && view.monthPaygCents >= view.capCents}
          />
          <StatCard
            label="Free credit"
            icon={<CreditCard size={14} aria-hidden />}
            value={usd(grantTotal)}
            sub={freeCreditRule(view)}
          />
        </div>

        <section aria-label="Card on file" className="flex flex-wrap items-center justify-between gap-3 rounded-3 border border-line-1 bg-bg-2 px-4 py-3">
          <p className="min-w-0 flex-1 text-[12px] text-fg-2">{cardLine(view.card)}</p>
          <Button
            variant={cardOn ? "secondary" : "primary"}
            size="sm"
            loading={busy === "card0"}
            disabled={busy !== null || !onSession}
            onClick={() => session("card", 0)}
          >
            {cardOn ? "Replace card" : "Add a card"}
          </Button>
        </section>

        <section aria-label="Top up" className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] text-fg-2">Add credit now:</span>
          {TOPUP_CHOICES.map((c) => (
            <Button
              key={c}
              size="sm"
              variant="secondary"
              loading={busy === "topup" + c}
              disabled={busy !== null || !onSession}
              onClick={() => session("topup", c)}
            >
              {usd(c)}
            </Button>
          ))}
        </section>

        <section aria-label="Spend cap" className="flex flex-wrap items-end gap-2">
          <Input
            label="Monthly pay-as-you-go cap (US dollars)"
            help={capHelp(view.maxCapCents)}
            error={capError ?? undefined}
            inputMode="numeric"
            value={cap}
            onChange={(e) => setCap(e.target.value)}
          />
          <Button size="sm" variant="secondary" loading={busy === "cap"} disabled={busy !== null || !onSetCap} onClick={saveCap}>
            Save cap
          </Button>
        </section>

        <section aria-label="Free credit">
          <h3 className="mb-1 text-[12px] font-medium text-fg-1">Free credit</h3>
          {view.grants.length === 0 ? (
            <p className="text-[12px] text-fg-3">No free credit yet.</p>
          ) : (
            <ul className="flex flex-col gap-1 text-[12px] text-fg-2">
              {view.grants.map((g) => (
                <li key={g.kind + g.at} className="flex justify-between gap-3">
                  <span>{grantLabel(g.kind)}</span>
                  <span className="tabular-nums">{usd(g.cents)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section aria-label="Usage by product">
          <h3 className="mb-1 text-[12px] font-medium text-fg-1">Usage by product</h3>
          {months.length === 0 ? (
            <p className="text-[12px] text-fg-3">No usage yet.</p>
          ) : (
            <div className="flex flex-col gap-3">
              {months.map((m) => (
                <div key={m.period}>
                  <div className="flex justify-between text-[12px] text-fg-1">
                    <span>
                      {monthLabel(m.period)}
                      {m.open ? " (so far)" : ""}
                    </span>
                    <span className="tabular-nums">{usd(m.totalCents)}</span>
                  </div>
                  <ul className="mt-1 flex flex-col gap-0.5 text-[12px] text-fg-3">
                    {m.rows.map((r) => (
                      <li key={r.product} className="flex justify-between gap-3">
                        <span>{r.label || r.product}</span>
                        <span className="tabular-nums">{usd(r.cents)}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </section>

        {view.invoices.length > 0 && (
          <section aria-label="Monthly statements">
            <h3 className="mb-1 text-[12px] font-medium text-fg-1">Monthly statements</h3>
            <ul className="flex flex-col gap-1 text-[12px] text-fg-2">
              {view.invoices.map((i) => (
                <li key={i.id} className="flex flex-wrap justify-between gap-3">
                  <span>{monthLabel(i.period)}</span>
                  <span className="tabular-nums">
                    usage {usd(i.usageCents)}, credit {usd(i.creditAppliedCents)}, billed {usd(i.billedCents)}
                    {(i.notBilledCents ?? 0) > 0 && <>, not billed {usd(i.notBilledCents ?? 0)}</>} ({i.status})
                  </span>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </Card>
  );
}
