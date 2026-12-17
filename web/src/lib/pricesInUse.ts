// pricesInUse - the Settings > Pricing "Prices in use" card's pure half
// (lane L-495). GET /api/config/pricing carries the table (in_use, resolved by
// the daemon's one resolver, cost.Engine.PricesInUse) and where the prices come
// from (posture, internal/pricingposture). Nothing here re-resolves a price:
// it searches, filters and words what the daemon sent.

/** The source of a price in use, as the daemon names it. */
export type PriceOrigin = "yours" | "organization" | "price_list" | "built_in" | "similar_model" | "none";

/** One model's rates, the subset of cost.Pricing this card shows (USD per million tokens). */
export type InUsePricing = {
  input: number;
  output: number;
  cache_read: number;
  cache_creation: number;
  long_context_threshold?: number;
  long_context_input?: number;
  long_context_output?: number;
  long_context_cache_read?: number;
  long_context_cache_creation?: number;
  peak?: {
    input: number;
    output: number;
    cache_read: number;
    cache_creation: number;
  } | null;
};

/** One row of the prices in use. */
export type PriceInUseRow = {
  model: string;
  pricing: InUsePricing;
  origin: PriceOrigin;
  /** The daemon's word for origin ("Yours", "Price list", ...). */
  label: string;
  /** The row a similar-model estimate was taken from. */
  priced_as?: string;
  /** What the developer's own row replaces. */
  replaces?: PriceInUseRow | null;
  /** The organization's own price wins over the developer's on this machine. */
  yours_set_aside?: boolean;
};

/** Where this machine's prices come from (internal/pricingposture.Posture). */
export type PricingPosture = {
  kind: "price_list" | "organization" | "built_in";
  label: string;
  line: string;
  summary: string;
  note?: string;
  version?: number;
  models?: number;
  from_price_list_version?: number;
  changed_at?: string;
  checked_at?: string;
  last_good_at?: string;
  checks?: "" | "price_list" | "organization";
  stale: boolean;
  warning?: string;
  next_step?: string;
  can_check_now: boolean;
  your_prices: string;
};

/** The part of GET /api/config/pricing this card reads. */
export type PricingInUseResponse = {
  available?: boolean;
  reason?: string;
  in_use?: PriceInUseRow[];
  posture?: PricingPosture;
};

/** The Source filter's choices, in the order the page shows them. */
export const ORIGIN_FILTERS: { value: "all" | PriceOrigin; label: string }[] = [
  { value: "all", label: "All" },
  { value: "yours", label: "Yours" },
  { value: "organization", label: "Your organization" },
  { value: "price_list", label: "Price list" },
  { value: "built_in", label: "Built in" },
  { value: "similar_model", label: "Similar model" },
  { value: "none", label: "No price" },
];

/** filterInUse keeps the rows whose model id contains query (any case) and whose origin matches. */
export function filterInUse(rows: PriceInUseRow[], query: string, origin: "all" | PriceOrigin): PriceInUseRow[] {
  const q = query.trim().toLowerCase();
  return rows.filter((r) => (origin === "all" || r.origin === origin) && (q === "" || r.model.toLowerCase().includes(q)));
}

/** ORIGIN_ORDER puts the rows a person most needs to see first: their own
 *  prices, then models with no price, then estimates from a similar model;
 *  every other row after them. Within a group, by model id. */
const ORIGIN_ORDER: Record<PriceOrigin, number> = {
  yours: 0,
  none: 1,
  similar_model: 2,
  organization: 3,
  price_list: 3,
  built_in: 3,
};

/** orderInUse sorts the rows by ORIGIN_ORDER, then by model id (a copy). */
export function orderInUse(rows: PriceInUseRow[]): PriceInUseRow[] {
  return [...rows].sort(
    (a, b) => (ORIGIN_ORDER[a.origin] ?? 3) - (ORIGIN_ORDER[b.origin] ?? 3) || a.model.localeCompare(b.model),
  );
}

/** originCounts counts the rows per origin, for the filter's labels. */
export function originCounts(rows: PriceInUseRow[]): Record<"all" | PriceOrigin, number> {
  const out: Record<"all" | PriceOrigin, number> = {
    all: rows.length,
    yours: 0,
    organization: 0,
    price_list: 0,
    built_in: 0,
    similar_model: 0,
    none: 0,
  };
  for (const r of rows) out[r.origin] = (out[r.origin] ?? 0) + 1;
  return out;
}

/** sourceText is the Source cell: the label, plus the row an estimate came from. */
export function sourceText(r: PriceInUseRow): string {
  if (r.origin === "similar_model" && r.priced_as) return `${r.label}: estimate from ${r.priced_as}`;
  return r.label;
}

/** rateText renders one rate (USD per million tokens) without a currency sign. */
export function rateText(n: number | undefined): string {
  if (n === undefined || !Number.isFinite(n)) return "-";
  if (n === 0) return "0";
  if (n >= 100) return n.toFixed(0);
  if (n >= 1) return String(Number(n.toFixed(3)));
  return String(Number(n.toPrecision(3)));
}

/** NO_PRICE_TEXT is what a model with no price reads as: never a zero rate. */
export const NO_PRICE_TEXT = "No price for this model. Add one under Your own prices.";

/** postureDate renders an RFC 3339 time as its UTC date, "" when absent or unreadable. */
export function postureDate(iso: string | undefined): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  return new Date(t).toISOString().slice(0, 10);
}

/**
 * CHANGE_APPLIES_LEAD says a price change does not reach stored costs by
 * itself; the page follows it with a link to Re-price stored costs.
 */
export const CHANGE_APPLIES_LEAD = "A price change applies to new activity. To apply it to costs already stored, use";
