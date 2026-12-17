import { useMemo, useState } from "react";
import { Coins, RefreshCw } from "lucide-react";
import { Button, Callout, ChartShell, Input, Select, Table, Tooltip } from "@/components/primitives";
import { ApiError, fetchJSON } from "@/lib/api";
import { fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";
import {
  CHANGE_APPLIES_LEAD,
  NO_PRICE_TEXT,
  ORIGIN_FILTERS,
  filterInUse,
  orderInUse,
  originCounts,
  rateText,
  sourceText,
  type PriceInUseRow,
  type PriceOrigin,
  type PricingInUseResponse,
  type PricingPosture,
} from "@/lib/pricesInUse";

// PricesInUseCard - Settings -> Pricing, first card (lane L-495).
//
// One line says where this machine's prices come from now (the public price
// list, the organization's list, or the prices built into this version), when
// they last changed and when they were last checked, with a plain warning and
// next step when that answer has gone stale. Below it, one searchable table of
// the prices IN USE per model, each with its source. Both halves come from GET
// /api/config/pricing: the daemon resolves every price (cost.Engine.PricesInUse)
// and the source line (internal/pricingposture); this card only searches,
// filters and lays them out.

const PATH = "/api/config/pricing";
const TH = "text-left font-semibold text-fg-3";
const NUM = "text-right font-mono tabular-nums";

export function PricesInUseCard({ refreshKey }: { refreshKey?: string }) {
  const res = useApi<PricingInUseResponse>(PATH, undefined, [refreshKey]);
  const [check, setCheck] = useState<CheckState>({ busy: false });

  async function checkNow() {
    setCheck({ busy: true });
    try {
      const out = await fetchJSON<{ message?: string }>(`${PATH}/check`, undefined, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      setCheck({ busy: false, message: out.message ?? "Checked.", tone: "success" });
      res.reload();
    } catch (e) {
      const text = e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e);
      setCheck({ busy: false, message: text, tone: "warn" });
    }
  }

  return <PricesInUseView data={res.data} error={res.error} loading={res.loading} check={check} onCheck={checkNow} />;
}

/** CheckState is the Check now button's state. */
export type CheckState = { busy: boolean; message?: string; tone?: "success" | "warn" };

/** PricesInUseView renders the card from a GET /api/config/pricing answer (no fetching of its own). */
export function PricesInUseView({
  data,
  error,
  loading,
  check,
  onCheck,
}: {
  data: PricingInUseResponse | null;
  error: Error | null;
  loading: boolean;
  check: CheckState;
  onCheck: () => void;
}) {
  const [query, setQuery] = useState("");
  const [origin, setOrigin] = useState<"all" | PriceOrigin>("all");
  const rows = useMemo(() => orderInUse(data?.in_use ?? []), [data]);
  const counts = useMemo(() => originCounts(rows), [rows]);
  const shown = useMemo(() => filterInUse(rows, query, origin), [rows, query, origin]);
  const posture = data?.posture;

  return (
    <ChartShell
      title="Prices in use"
      icon={Coins}
      sub="What each model costs on this machine now, and where that price comes from."
      right={
        posture?.can_check_now ? (
          <Tooltip content="Check the public price list for a newer version now">
            <Button size="sm" iconLeft={RefreshCw} onClick={onCheck} disabled={check.busy}>
              {check.busy ? "Checking..." : "Check now"}
            </Button>
          </Tooltip>
        ) : undefined
      }
    >
      {error && !data ? (
        <p className="text-[12px] text-fg-3">The prices in use could not be read: {error.message}</p>
      ) : data?.available === false ? (
        <p className="text-[12px] text-fg-3">{data.reason ?? "This dashboard cannot report the prices in use."}</p>
      ) : (
        <div className="space-y-3">
          {posture && <SourceLine posture={posture} />}
          {check.message && (
            <p className={check.tone === "warn" ? "text-[12px] text-warn" : "text-[12px] text-fg-2"} role="status">
              {check.message}
            </p>
          )}
          {posture?.your_prices && <p className="text-[12px] text-fg-2">{posture.your_prices}</p>}
          <p className="text-[12px] text-fg-3">
            {CHANGE_APPLIES_LEAD}{" "}
            <a href="#reprice-stored-costs" className="text-accent hover:text-accent-strong">
              Re-price stored costs
            </a>
            .
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-56">
              <Input
                aria-label="Search models"
                placeholder="Search models"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <div className="w-56">
              <Select
                aria-label="Source"
                value={origin}
                onChange={(e) => setOrigin(e.target.value as "all" | PriceOrigin)}
                options={ORIGIN_FILTERS.map((f) => ({
                  value: f.value,
                  label: f.value === "all" ? `Every source (${counts.all})` : `${f.label} (${counts[f.value]})`,
                }))}
              />
            </div>
          </div>
          <InUseTable rows={shown} total={rows.length} loading={loading && !data} />
        </div>
      )}
    </ChartShell>
  );
}

// SourceLine is the one line: where prices come from, and the warning with its
// next step when the answer is stale or the source refuses.
function SourceLine({ posture }: { posture: PricingPosture }) {
  return (
    <div className="space-y-2">
      <p className="text-[12.5px] text-fg-1">
        <span className="font-semibold text-fg-0">Prices from: </span>
        {posture.line}
      </p>
      {posture.warning && (
        <Callout tone="warn" title={posture.warning}>
          {posture.next_step}
        </Callout>
      )}
    </div>
  );
}

function InUseTable({ rows, total, loading }: { rows: PriceInUseRow[]; total: number; loading: boolean }) {
  if (loading) return <p className="text-[12px] text-fg-3">Loading the prices in use...</p>;
  if (total === 0) return <p className="text-[12px] text-fg-3">No prices are in use yet.</p>;
  if (rows.length === 0) return <p className="text-[12px] text-fg-3">No model matches this search and source.</p>;
  return (
    <Table
      size="sm"
      maxHeight={420}
      stickyHead
      minWidth={520}
      head={
        <tr>
          <th className={TH}>Model</th>
          <th className={TH}>Source</th>
          <th className={`${TH} text-right`}>Input</th>
          <th className={`${TH} text-right`}>Output</th>
          <th className={`${TH} text-right`}>Cache read</th>
          <th className={`${TH} text-right`}>Cache write</th>
        </tr>
      }
    >
      {rows.map((r) => (
        <InUseRow key={r.model} row={r} />
      ))}
      <tr>
        <td colSpan={6} className="pt-2 text-[11px] text-fg-3">
          Rates are USD per million tokens. Showing {rows.length} of {total}.
        </td>
      </tr>
    </Table>
  );
}

function InUseRow({ row }: { row: PriceInUseRow }) {
  const p = row.pricing;
  return (
    <>
      <tr>
        <td className="font-mono text-[11.5px] text-fg-1">{row.model}</td>
        <td className="text-fg-2">
          {sourceText(row)}
          {row.yours_set_aside && (
            <span className="block text-[11px] text-fg-3">{"Your organization's price wins over yours on this machine."}</span>
          )}
        </td>
        {row.origin === "none" ? (
          <td colSpan={4} className="text-fg-3">
            {NO_PRICE_TEXT}
          </td>
        ) : (
          <>
            <td className={NUM}>{rateText(p.input)}</td>
            <td className={NUM}>{rateText(p.output)}</td>
            <td className={NUM}>{rateText(p.cache_read)}</td>
            <td className={NUM}>{rateText(p.cache_creation)}</td>
          </>
        )}
      </tr>
      {row.origin !== "none" && (p.long_context_threshold ?? 0) > 0 && (
        <SubRow
          label={`Above ${fmtInt(p.long_context_threshold)} tokens`}
          input={p.long_context_input}
          output={p.long_context_output}
          cacheRead={p.long_context_cache_read}
          cacheWrite={p.long_context_cache_creation}
        />
      )}
      {row.origin !== "none" && p.peak && (
        <SubRow
          label="At peak times"
          input={p.peak.input}
          output={p.peak.output}
          cacheRead={p.peak.cache_read}
          cacheWrite={p.peak.cache_creation}
        />
      )}
      {row.replaces && (
        <tr>
          <td />
          <td className="text-[11px] text-fg-3">
            Replaces: {sourceText(row.replaces)}
          </td>
          {row.replaces.origin === "none" ? (
            <td colSpan={4} className="text-[11px] text-fg-3">
              no price
            </td>
          ) : (
            <>
              <td className={`${NUM} text-[11px] text-fg-3 line-through`}>{rateText(row.replaces.pricing.input)}</td>
              <td className={`${NUM} text-[11px] text-fg-3 line-through`}>{rateText(row.replaces.pricing.output)}</td>
              <td className={`${NUM} text-[11px] text-fg-3 line-through`}>{rateText(row.replaces.pricing.cache_read)}</td>
              <td className={`${NUM} text-[11px] text-fg-3 line-through`}>{rateText(row.replaces.pricing.cache_creation)}</td>
            </>
          )}
        </tr>
      )}
    </>
  );
}

function SubRow({
  label,
  input,
  output,
  cacheRead,
  cacheWrite,
}: {
  label: string;
  input?: number;
  output?: number;
  cacheRead?: number;
  cacheWrite?: number;
}) {
  return (
    <tr>
      <td />
      <td className="text-[11px] text-fg-3">{label}</td>
      <td className={`${NUM} text-[11px] text-fg-3`}>{rateText(input)}</td>
      <td className={`${NUM} text-[11px] text-fg-3`}>{rateText(output)}</td>
      <td className={`${NUM} text-[11px] text-fg-3`}>{rateText(cacheRead)}</td>
      <td className={`${NUM} text-[11px] text-fg-3`}>{rateText(cacheWrite)}</td>
    </tr>
  );
}
