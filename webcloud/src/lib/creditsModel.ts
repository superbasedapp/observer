// creditsModel - the pure rules of the Billing page's "Usage credits" panel
// (docs/credits-billing.md "Portal"): money in integer cents, the spend cap
// field, the card line and the usage-by-product rows. No fetch, no React;
// creditsModel.test.ts pins each rule. The server owns every number: this
// only formats and validates what the person types before it is sent.

/** CreditsCard is the card on file, display facts only. */
export interface CreditsCard {
  status: "none" | "on_file" | "removed";
  brand?: string;
  last4?: string;
  exp?: string;
  chargeable: boolean;
  testCard?: boolean;
  /** Saved, but Paddle sent no card details yet: the card credit is being checked. */
  checking?: boolean;
  /** Checked, but the card already earned its card credit on another
   *  account (a card's credit is given once): this account got none. */
  creditUsedElsewhere?: boolean;
}

/** CreditsUsage is one product's usage in one month. */
export interface CreditsUsage {
  period: string;
  product: string;
  label: string;
  cents: number;
  open: boolean;
}

/** CreditsGrant is one free-credit row. */
export interface CreditsGrant {
  kind: string;
  cents: number;
  at: string;
  note: string;
}

/** usd renders integer cents as US dollars ("$12.34", "-$1.00"). */
export function usd(cents: number): string {
  const n = Math.round(cents);
  const sign = n < 0 ? "-" : "";
  const abs = Math.abs(n);
  const dollars = Math.floor(abs / 100).toLocaleString("en-US");
  return `${sign}$${dollars}.${String(abs % 100).padStart(2, "0")}`;
}

/** CapParse is the spend cap field read into cents, or why it cannot be. */
export type CapParse = { cents: number; error?: undefined } | { cents?: undefined; error: string };

/** parseCapDollars reads the spend cap field: whole US dollars from $0 to
 *  the server's maximum ("0" means no pay-as-you-go: credit only). */
export function parseCapDollars(input: string, maxCents: number): CapParse {
  const s = input.trim().replace(/^\$/, "").replace(/,/g, "");
  if (!/^\d+$/.test(s)) {
    return { error: "Enter whole dollars, such as 50." };
  }
  const cents = Number(s) * 100;
  if (!Number.isSafeInteger(cents) || cents > maxCents) {
    return { error: `The cap is at most ${usd(maxCents)} a month.` };
  }
  return { cents };
}

/** TOPUP_CHOICES are the top-up amounts the panel offers (the server takes
 *  whole dollars from $10 to $1,000). */
export const TOPUP_CHOICES = [1000, 2500, 5000, 10000] as const;

/** cardLine is the one sentence about the card on file. */
export function cardLine(card: CreditsCard): string {
  switch (card.status) {
    case "on_file": {
      if (card.checking) {
        return "Your card is saved. The card credit is being checked and is added here once that is done. Usage past your credit is charged to the card each month, up to your cap.";
      }
      const what = [card.brand ? capitalize(card.brand) : "Card", card.last4 ? `ending ${card.last4}` : ""]
        .filter(Boolean)
        .join(" ");
      const test = card.testCard ? " (a test card: nothing is charged)" : "";
      const used = card.creditUsedElsewhere
        ? " This card already earned its card credit on another account, so no card credit was added here."
        : "";
      return card.chargeable
        ? `${what} is on file${test}. Usage past your credit is charged to it each month, up to your cap.${used}`
        : `${what} is on file but cannot be charged. Add a card to pay as you go.${used}`;
    }
    case "removed":
      return "Your card was removed. Usage stops when your credit runs out.";
    default:
      return "No card on file. Your free credit runs out, then usage stops until you add a card.";
  }
}

/** showUsageCredits: the Billing page mounts the panel (and so calls the
 *  credits API) only when the billing view says the deployment runs usage
 *  credits. An older server that does not send the flag shows nothing. */
export function showUsageCredits(billing: { usage_credits?: boolean }): boolean {
  return billing.usage_credits === true;
}

/** capLine is the spend cap's detail line. A $0 cap is a cap, not a
 *  missing one: no further usage past the credit is billed (a cap lowered
 *  to $0 mid-month keeps what was already billable). */
export function capLine(capCents: number): string {
  return capCents > 0 ? `of a ${usd(capCents)} cap` : "cap $0: credit only, no further usage past it is billed";
}

/** autoTopUpOffLine says why auto top-up is off and how to turn it on: a
 *  declined auto top-up is final for that charge and turns auto top-up
 *  off until the customer turns it on again or changes the card. */
export function autoTopUpOffLine(why: string): string {
  const reason = why.trim() || "the card on file declined an auto top-up";
  return `${capitalize(reason)}. Turn it on again here, or replace the card.`;
}

/** capHelp is the spend cap field's help (design section 2.1): a new cap
 *  applies at once, and lowering it never takes back usage already
 *  billable this month, so a month bills at most the larger of the cap at
 *  its end and what was billable when the cap was lowered. */
export function capHelp(maxCapCents: number): string {
  return (
    `0 means credit only. At most ${usd(maxCapCents)} a month. A new cap applies at once: ` +
    "new usage stops at it. Lowering it never takes back usage already billable this month."
  );
}

/** creditLeftLine is the credit's detail line. The usage figure is every
 *  month not yet billed (a month stays open until it is closed, so just
 *  after a month ends it holds two), never called "this month". */
export function creditLeftLine(balanceCents: number, openUsageCents: number): string {
  return `balance ${usd(balanceCents)}, usage not yet billed ${usd(openUsageCents)}`;
}

/** checkoutFailure says why the payment window did not open. */
export function checkoutFailure(err: unknown): string {
  const why = err instanceof Error && err.message ? err.message : "it did not load";
  return `The payment window did not open (${why}). Check that your browser allows js.paddle.com and pop-ups for this page, then try again.`;
}

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** UsageMonth is one month's usage rows with their total. */
export interface UsageMonth {
  period: string;
  open: boolean;
  totalCents: number;
  rows: CreditsUsage[];
}

/** usageByMonth groups usage rows by month, newest first, products in the
 *  order the server sent them, and drops zero rows. */
export function usageByMonth(rows: CreditsUsage[]): UsageMonth[] {
  const months = new Map<string, UsageMonth>();
  for (const r of rows) {
    if (r.cents === 0) continue;
    let m = months.get(r.period);
    if (!m) {
      m = { period: r.period, open: r.open, totalCents: 0, rows: [] };
      months.set(r.period, m);
    }
    m.open = m.open || r.open;
    m.totalCents += r.cents;
    m.rows.push(r);
  }
  return [...months.values()].sort((a, b) => (a.period < b.period ? 1 : a.period > b.period ? -1 : 0));
}

/** monthLabel renders "2026-11" as "November 2026". */
export function monthLabel(period: string): string {
  const m = /^(\d{4})-(\d{2})$/.exec(period);
  if (!m) return period;
  const d = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, 1));
  return d.toLocaleString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
}

/** GRANT_LABELS names the free-credit kinds. */
export const GRANT_LABELS: Record<string, string> = {
  starter: "Starter credit",
  verified: "Card on file credit",
};

/** grantLabel names a grant kind, never showing a raw token. */
export function grantLabel(kind: string): string {
  return GRANT_LABELS[kind] ?? "Free credit";
}
