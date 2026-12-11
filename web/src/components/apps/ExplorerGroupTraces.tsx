import { useMemo } from "react";
import type { ColumnDef } from "@tanstack/react-table";
import { X } from "lucide-react";
import { Button, ChartShell, DataTable, EmptyState, TableSkeleton } from "@/components/primitives";
import { VocabDefPill } from "@shared/primitives/VocabDefPill";
import { TRACE_STATUS } from "@shared/lib/obsVocab";
import { compact, dateTime, ms } from "@shared/lib/displayFormat";
import { useApi } from "@/lib/useApi";
import { ReadState } from "@/components/apps/AppsChrome";

// ExplorerGroupTraces - the traces of one group of the Traces page's
// group-by view, for the fields the flat list has no filter for
// (environment, release, model, tag). It reads GET /api/obs/explorer/traces,
// the explorer's filtered trace list `observer obs traces list` prints (T18),
// with the page's own filters plus the group's field.

/** EXPLORER_FIELD maps a group-by mode to the explorer's filter parameter. */
export const EXPLORER_FIELD: Record<string, string> = {
  environment: "environment",
  release: "release",
  model: "model",
  tag: "trace_tag",
};

type ExplorerTraceRow = {
  trace_id: string;
  root_name: string;
  status: string;
  service: string;
  environment: string;
  release: string;
  user: string;
  span_count: number;
  total_tokens: number;
  duration_ms: number;
  started_at: string;
};

type ExplorerTraces = { total: number; limit: number; offset: number; traces: ExplorerTraceRow[] };

export function ExplorerGroupTraces({
  by,
  groupKey,
  filters,
  onOpen,
  onClose,
}: {
  by: string;
  groupKey: string;
  filters: Record<string, string | number>;
  onOpen: (traceId: string) => void;
  onClose: () => void;
}) {
  const field = EXPLORER_FIELD[by];
  const params: Record<string, string | number> = { ...filters, limit: 100 };
  if (field) params[field] = groupKey;
  const q = useApi<ExplorerTraces>(field ? "/api/obs/explorer/traces" : null, params, [JSON.stringify(params)]);
  const columns = useMemo<ColumnDef<ExplorerTraceRow, any>[]>(
    () => [
      {
        accessorKey: "root_name",
        header: "Trace",
        cell: (c) => (
          <span className="block max-w-[240px] truncate font-medium text-fg-1" title={c.row.original.trace_id}>
            {c.row.original.root_name || c.row.original.trace_id}
          </span>
        ),
      },
      { accessorKey: "status", header: "Status", cell: (c) => <VocabDefPill of={TRACE_STATUS} value={c.row.original.status} /> },
      { accessorKey: "service", header: "Service" },
      { accessorKey: "user", header: "End user" },
      { accessorKey: "span_count", header: "Spans", cell: (c) => compact(c.row.original.span_count), meta: { align: "right" } },
      { accessorKey: "total_tokens", header: "Tokens", cell: (c) => compact(c.row.original.total_tokens), meta: { align: "right" } },
      { accessorKey: "duration_ms", header: "Duration", cell: (c) => ms(c.row.original.duration_ms), meta: { align: "right" } },
      { accessorKey: "started_at", header: "Started", cell: (c) => dateTime(c.row.original.started_at), meta: { align: "right" } },
    ],
    [],
  );
  if (!field) return null;
  const rows = q.data?.traces ?? [];
  return (
    <ChartShell
      title={`Traces where ${by} is ${groupKey || "(none)"}`}
      sub={q.data ? `${compact(q.data.total)} matching${q.data.total > rows.length ? `, newest ${rows.length} shown` : ""}` : undefined}
      right={
        <Button size="sm" variant="ghost" iconLeft={X} onClick={onClose}>
          Close
        </Button>
      }
      stale={q.isStale}
    >
      <ReadState error={q.error} onRetry={q.reload} feature="Traces" />
      {q.loading && !q.data ? (
        <TableSkeleton rows={5} />
      ) : !q.error && rows.length === 0 ? (
        <EmptyState variant="inline" title="No traces in this group" body="Widen the window or clear a filter." />
      ) : (
        !q.error && <DataTable data={rows} columns={columns} rowKey={(r) => r.trace_id} onRowClick={(r) => onOpen(r.trace_id)} zebra minWidth={900} />
      )}
    </ChartShell>
  );
}

type Conventions = { profiles: { profile: string; span_count: number }[]; total_spans: number; fallback_union_share: number };

const PROFILE_LABEL: Record<string, string> = {
  genai: "OpenTelemetry GenAI",
  openinference: "OpenInference",
  fallback_union: "Not recognized (read by every known name)",
  "": "Recorded before conventions were tracked",
};

/** SpanConventions - which span naming conventions the machine's spans
 *  follow (GET /api/obs/conventions, `observer obs conventions`): the share
 *  a convention could not be recognized for is the share whose model and
 *  token fields may be missing on this page. */
export function SpanConventions() {
  const q = useApi<Conventions>("/api/obs/conventions");
  const d = q.data;
  if (!d || d.total_spans === 0) return null;
  return (
    <details className="rounded-3 border border-line-2 bg-bg-2 px-3 py-2 text-[11.5px]" data-testid="apps-span-conventions">
      <summary className="cursor-pointer text-fg-2">
        Span conventions: {compact(d.total_spans)} spans, {(d.fallback_union_share * 100).toFixed(1)}% not recognized
      </summary>
      <ul className="mt-2 space-y-0.5">
        {d.profiles.map((p) => (
          <li key={p.profile} className="flex justify-between gap-4">
            <span className="text-fg-2">{PROFILE_LABEL[p.profile] ?? p.profile}</span>
            <span className="font-mono text-fg-1">{compact(p.span_count)}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}
