import { useState } from "react";
import { ChartShell, SegmentedControl, Table } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { costLabel, fmtCompact, fmtCost, fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";
import type { CostSummary } from "@/lib/types";
import type { QueryParams } from "@/lib/api";

// CostRollupCard - the Cost page's "Cost by project, tool, day or session":
// the web twin of `observer cost --group-by <key>` (T18). It reads the same
// rollup the CLI prints, GET /api/cost?group_by=<key>, with the page's
// window and filters. Model grouping is the table above it (/api/models,
// the same engine), so it is not offered twice.

const GROUPS = [
  { value: "project", label: "Project" },
  { value: "tool", label: "Tool" },
  { value: "day", label: "Day" },
  { value: "session", label: "Session" },
] as const;

type Group = (typeof GROUPS)[number]["value"];

const SHOWN = 25;

function rowTokens(r: CostSummary["rows"][number]): number {
  return (r.tokens.input || 0) + (r.tokens.output || 0) + (r.tokens.cache_read || 0) + (r.tokens.cache_creation || 0);
}

export function CostRollupCard({ params, deps }: { params: QueryParams; deps: unknown[] }) {
  const [group, setGroup] = useState<Group>("project");
  const q = useApi<CostSummary>("/api/cost", { ...params, group_by: group }, [group, ...deps]);
  const rows = q.data?.rows ?? [];
  const label = GROUPS.find((g) => g.value === group)?.label ?? group;
  return (
    <ChartShell
      title={costLabel(`Cost by ${label.toLowerCase()}`, `Usage by ${label.toLowerCase()}`)}
      sub="The rollup `observer cost --group-by` prints, for this window and filters."
      right={<SegmentedControl size="sm" value={group} onChange={setGroup} options={GROUPS.map((g) => ({ value: g.value, label: g.label }))} />}
      stale={q.isStale}
    >
      <ChartState
        loading={q.loading && !q.data}
        stale={q.isStale}
        onRetry={q.reload}
        error={q.error}
        denied={q.denied}
        deniedPermission={q.deniedPermission}
        empty={!q.loading && rows.length === 0}
        emptyHint="No cost in this window."
      >
        <Table
          minWidth={560}
          head={
            <tr>
              <th className="pb-1.5 pr-3 font-semibold">{label}</th>
              <th className="pb-1.5 pr-3 text-right font-semibold">Turns</th>
              <th className="pb-1.5 pr-3 text-right font-semibold">Tokens</th>
              <th className="pb-1.5 text-right font-semibold">{costLabel("Cost", "Usage")}</th>
            </tr>
          }
        >
          {rows.slice(0, SHOWN).map((r) => (
            <tr key={r.key} className="border-t border-line-1 text-[11.5px]">
              <td className="max-w-[360px] truncate py-1.5 pr-3 font-mono text-fg-1" title={r.key}>
                {r.key || "(none)"}
              </td>
              <td className="py-1.5 pr-3 text-right font-mono text-fg-2">{fmtInt(r.turn_count)}</td>
              <td className="py-1.5 pr-3 text-right font-mono text-fg-2">{fmtCompact(rowTokens(r))}</td>
              <td className="py-1.5 text-right font-mono text-fg-1">{fmtCost(r.cost_usd, rowTokens(r))}</td>
            </tr>
          ))}
        </Table>
        {rows.length > SHOWN && (
          <p className="mt-2 text-[11px] text-fg-3">
            Top {SHOWN} of {fmtInt(rows.length)}. The CLI prints them all.
          </p>
        )}
      </ChartState>
    </ChartShell>
  );
}
