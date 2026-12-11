import { memo, useMemo } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ChartTooltip } from "@shared/charts/ChartTooltip";
import { bucketTooltipLabel, CHART_AXIS, CHART_GRID, timeAxis } from "@shared/charts/common";
import { useChartMotion } from "@shared/charts/useChartMotion";
import type { Granularity } from "@shared/lib/granularity";
import type { CostPoint } from "@/lib/types";

// CacheShareChart - the cache read share per bucket on the Cost page: the web
// twin of `observer chart cache-share` (T18.3). Same buckets
// (/api/timeseries/cost) and the same formula as the CLI's
// cost.CacheReadShare: cache_read / (input + cache_read + cache_creation). A
// bucket with no input-side tokens is a gap, never a zero.

/** cacheReadShare is cost.CacheReadShare (null when it has no denominator). */
export function cacheReadShare(p: Pick<CostPoint, "input" | "cache_read" | "cache_creation">): number | null {
  const denom = p.input + p.cache_read + p.cache_creation;
  if (denom <= 0 || p.cache_read < 0) return null;
  return p.cache_read / denom;
}

/** overallCacheReadShare is the window's share (the CLI's `overall`). */
export function overallCacheReadShare(data: CostPoint[]): number | null {
  return cacheReadShare(
    data.reduce(
      (a, p) => ({ input: a.input + p.input, cache_read: a.cache_read + p.cache_read, cache_creation: a.cache_creation + p.cache_creation }),
      { input: 0, cache_read: 0, cache_creation: 0 },
    ),
  );
}

export const CacheShareChart = memo(function CacheShareChart({
  data,
  height = 180,
  granularity = "1d",
}: {
  data: CostPoint[];
  height?: number;
  granularity?: Granularity;
}) {
  const pts = useMemo(() => data.map((p) => ({ bucket: p.bucket, t: p.t, share: cacheReadShare(p) })), [data]);
  const motion = useChartMotion(pts, "bucket");
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={pts} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
        <CartesianGrid {...CHART_GRID} />
        <XAxis {...CHART_AXIS} {...timeAxis(pts, granularity)} />
        <YAxis {...CHART_AXIS} domain={[0, 1]} tickFormatter={(v) => (typeof v === "number" ? `${Math.round(v * 100)}%` : "")} />
        <Tooltip
          content={
            <ChartTooltip
              labelKey="bucket"
              labelFormatter={bucketTooltipLabel(granularity)}
              formatItem={(name, value) =>
                name === "share" ? (typeof value === "number" ? `Cache read share: ${(value * 100).toFixed(1)}%` : "Cache read share: -") : `${name}: ${value}`
              }
            />
          }
          cursor={{ stroke: "var(--line-3)" }}
        />
        <Line {...motion} type="monotone" dataKey="share" stroke="var(--accent)" strokeWidth={1.8} dot={{ r: 2.5, fill: "var(--accent)" }} connectNulls={false} />
      </LineChart>
    </ResponsiveContainer>
  );
});
