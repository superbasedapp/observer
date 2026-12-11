import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import type { ColumnDef } from "@tanstack/react-table";
import { FlaskConical } from "lucide-react";
import { Button, ChartShell, DataTable, EmptyState, Input, PageHeader, SlideOver, StatCard, StatStrip, TableSkeleton, ErrorState, InlineLoading } from "@/components/primitives";
import { ApiError, apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { VocabPill } from "@shared/lib/vocabPill";
import { JOB_STATUS } from "@shared/lib/sessionVocab";
import { VocabDefPill } from "@shared/primitives/VocabDefPill";
import { EVAL_VERDICT } from "@shared/lib/obsVocab";
import { ScorerChips, evalScoreColumns, type PlaneAEvalScore } from "@shared/components/planea/evals";
import { compact, dateTime, num, pct1 } from "@shared/lib/displayFormat";
import { GatedLink } from "@/components/GatedLink";
import { useApi } from "@/lib/useApi";
import { navIcon } from "@/lib/nav";
import type { AppEvalDataset, AppEvalRun, AppEvalRunDetail } from "@/lib/planeaApi";
import { AppsGate, ReadState } from "@/components/apps/AppsChrome";
import { AppReviewQueues } from "@/components/apps/AppReviewQueues";
import { AppsMetricIcon } from "@/components/apps/AppsMetricIcon";
import { EvalScorersNote } from "./apps/EvalScorersNote";
import { EvalRunCard, FromTracesForm } from "./apps/EvalRunCard";

// Your apps > Evals (Plane A lane B5, plan W2-5, node parity for W3-2): the
// machine's eval datasets and runs (GET /api/obs/eval/datasets, /runs,
// /run/{id}; experiments posted by the SDK land here as runs,
// contracts/experiments.md section 6). A run opens its per-item scores in
// the shared eval-score columns.

export function AppEvalsPage() {
  const [sp, setSp] = useSearchParams();
  const runId = sp.get("run");
  const datasets = useApi<{ datasets: AppEvalDataset[] }>("/api/obs/eval/datasets");
  const runs = useApi<{ runs: AppEvalRun[] }>("/api/obs/eval/runs", { limit: 200 });
  const open = (id: string | null) => {
    const next = new URLSearchParams(sp);
    if (id) next.set("run", id);
    else next.delete("run");
    setSp(next, { replace: true });
  };
  const dsColumns = useMemo<ColumnDef<AppEvalDataset, any>[]>(
    () => [
      {
        accessorKey: "name",
        header: "Dataset",
        cell: (c) => (
          <div className="min-w-0">
            <div className="font-medium text-fg-1">{c.row.original.name}</div>
            {c.row.original.description && <div className="truncate text-[11px] text-fg-3">{c.row.original.description}</div>}
          </div>
        ),
      },
      { accessorKey: "item_count", header: "Items", cell: (c) => num(c.row.original.item_count), meta: { align: "right" } },
      { accessorKey: "created_at", header: "Created", cell: (c) => dateTime(c.row.original.created_at), meta: { align: "right" } },
    ],
    [],
  );
  const runColumns = useMemo<ColumnDef<AppEvalRun, any>[]>(
    () => [
      { accessorKey: "name", header: "Run", cell: (c) => <span className="font-medium text-fg-1">{c.row.original.name || `run ${c.row.original.id}`}</span> },
      { accessorKey: "dataset_name", header: "Dataset" },
      { accessorKey: "scorers", header: "Scorers", cell: (c) => <ScorerChips scorers={c.row.original.scorers} /> },
      { accessorKey: "status", header: "Status", cell: (c) => <VocabPill vocab="jobStatus" table={JOB_STATUS} value={c.row.original.status} /> },
      {
        id: "pass",
        header: "Passed",
        cell: (c) => (c.row.original.total > 0 ? `${c.row.original.passed}/${c.row.original.total} (${pct1(c.row.original.passed / c.row.original.total)})` : "-"),
        meta: { align: "right" },
      },
      { accessorKey: "mean_score", header: "Mean score", cell: (c) => c.row.original.mean_score.toFixed(3), meta: { align: "right", mono: true } },
      { accessorKey: "started_at", header: "Started", cell: (c) => dateTime(c.row.original.started_at), meta: { align: "right" } },
    ],
    [],
  );
  const runRows = runs.data?.runs ?? [];
  const dsRows = datasets.data?.datasets ?? [];
  return (
    <div className="space-y-6 p-4 sm:p-6">
      <PageHeader
        icon={navIcon("app-evals")}
        title="Evals"
        sub="Datasets of your apps' traces and the eval runs scored against them, including the SDK's experiments."
      />
      <AppsGate>
        <StatStrip cols={3} ariaLabel="Evals summary" className="">
          <StatCard label="Datasets" icon={<AppsMetricIcon metric="datasets" />} loading={datasets.loading} value={compact(dsRows.length)} />
          <StatCard label="Runs" icon={<AppsMetricIcon metric="runs" />} loading={runs.loading} value={compact(runRows.length)} />
          <StatCard
            label="Items scored"
            icon={<AppsMetricIcon metric="items" />}
            loading={runs.loading}
            value={compact(runRows.reduce((s, r) => s + r.total, 0))}
          />
        </StatStrip>
        <EvalScorersNote />
        <ChartShell title="Runs">
          <ReadState error={runs.error} onRetry={runs.reload} feature="Eval runs" />
          {runs.loading && !runs.data ? (
            <TableSkeleton rows={6} />
          ) : !runs.error && runRows.length === 0 ? (
            <EmptyState
              variant="inline"
              icon={FlaskConical}
              title="No eval runs yet"
              body="Run an experiment from the SDK: each run and its scores land here."
            />
          ) : (
            !runs.error && <DataTable data={runRows} columns={runColumns} rowKey={(r) => String(r.id)} onRowClick={(r) => open(String(r.id))} zebra minWidth={900} />
          )}
        </ChartShell>
        <EvalRunCard datasets={dsRows.map((d) => d.name)} onRan={runs.reload} />
        <ChartShell
          title="Datasets"
          right={
            <div className="flex flex-wrap items-end gap-2">
              <FromTracesForm onCreated={datasets.reload} />
              <NewDatasetForm onCreated={datasets.reload} />
            </div>
          }
        >
          <ReadState error={datasets.error} onRetry={datasets.reload} feature="Datasets" />
          {datasets.loading && !datasets.data ? (
            <TableSkeleton rows={4} />
          ) : !datasets.error && dsRows.length === 0 ? (
            <EmptyState variant="inline" title="No datasets yet" body="An experiment from the SDK creates its dataset here." />
          ) : (
            !datasets.error && <DataTable data={dsRows} columns={dsColumns} rowKey={(r) => String(r.id)} zebra minWidth={620} />
          )}
        </ChartShell>
        <AppReviewQueues />
      </AppsGate>
      <SlideOver open={runId !== null} onClose={() => open(null)} width={880} bodyClassName="p-5" title="Eval run" subtitle={runId ?? undefined}>
        {runId && <RunDetail key={runId} id={runId} />}
      </SlideOver>
    </div>
  );
}

function RunDetail({ id }: { id: string }) {
  const q = useApi<AppEvalRunDetail>(`/api/obs/eval/run/${encodeURIComponent(id)}`);
  const columns = useMemo(
    () =>
      evalScoreColumns<PlaneAEvalScore & { item_id: number }>((s) => (
        <GatedLink
          to={`/apps/traces?trace=${encodeURIComponent(s.trace_id)}`}
          managed={<span className="font-mono text-[11px] text-fg-3">{(s.span_id || s.trace_id).slice(0, 10)}</span>}
          className="font-mono text-[11px] text-accent hover:underline"
        >
          {(s.span_id || s.trace_id).slice(0, 10)}
        </GatedLink>
      )),
    [],
  );
  if (q.error) return <ErrorState error={q.error} onRetry={q.reload} />;
  if (!q.data) return <InlineLoading label="Loading the run..." />;
  const { run, scores } = q.data;
  const rows = scores.map((s) => ({
    item_id: s.item_id,
    trace_id: s.trace_id,
    span_id: s.span_id,
    scorer_name: s.scorer,
    score: s.score,
    passed: s.passed,
    rationale: s.rationale,
    reviewed: false,
  }));
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-[12px] text-fg-2">
        <span className="font-medium text-fg-1">{run.name || `run ${run.id}`}</span>
        <span className="text-fg-3">·</span>
        <span>{run.dataset_name}</span>
        <span className="text-fg-3">·</span>
        <VocabDefPill of={EVAL_VERDICT} value={run.total > 0 && run.passed === run.total ? "pass" : "fail"}>
          {run.passed}/{run.total} passed
        </VocabDefPill>
        <span className="text-fg-3">·</span>
        <span>{dateTime(run.started_at)}</span>
      </div>
      <ExperimentSummary id={id} />
      <DataTable data={rows} columns={columns} rowKey={(r) => `${r.item_id}:${r.scorer_name}`} zebra minWidth={760} />
    </div>
  );
}

/** One SDK experiment (GET /api/obs/eval/experiments/{id}, the machine
 *  contract the SDK and `observer eval run` read): its snapshot, pass rate
 *  and per-scorer tallies. */
type Experiment = {
  id: string;
  name: string;
  status: string;
  dataset_id: string;
  snapshot_version: number;
  item_count: number;
  total: number;
  passed: number;
  pass_rate: number | null;
  scorers: { name: string; count: number; passed: number; mean: number | null }[];
  created_at: string;
  finished_at: string;
};

// ExperimentSummary renders the experiment view of a run the SDK opened. A
// run scored from the CLI is not an experiment: the route answers 404 and
// nothing is shown.
function ExperimentSummary({ id }: { id: string }) {
  const q = useApi<Experiment>(`/api/obs/eval/experiments/${encodeURIComponent(id)}`);
  if (q.error instanceof ApiError && q.error.status === 404) return null;
  if (q.error) return <ErrorState error={q.error} onRetry={q.reload} />;
  const x = q.data;
  if (!x) return null;
  return (
    <div className="rounded-2 border border-line-2 bg-bg-2 p-3 text-[12px]" data-testid="eval-experiment">
      <div className="mb-1.5 font-medium text-fg-1">Experiment</div>
      <div className="flex flex-wrap gap-x-5 gap-y-1 text-fg-2">
        <span>Status: {x.status}</span>
        <span>
          Items: {num(x.item_count)} (dataset snapshot {x.snapshot_version})
        </span>
        <span>Pass rate: {x.pass_rate == null ? "not scored yet" : pct1(x.pass_rate)}</span>
        {x.finished_at && <span>Finished: {dateTime(x.finished_at)}</span>}
      </div>
      {x.scorers.length > 0 && (
        <table className="mt-2 w-full text-left">
          <thead className="text-fg-3">
            <tr>
              <th className="py-1 pr-3 font-normal">Scorer</th>
              <th className="py-1 pr-3 text-right font-normal">Scored</th>
              <th className="py-1 pr-3 text-right font-normal">Passed</th>
              <th className="py-1 text-right font-normal">Mean</th>
            </tr>
          </thead>
          <tbody>
            {x.scorers.map((t) => (
              <tr key={t.name} className="border-t border-line-1">
                <td className="py-1 pr-3 text-fg-1">{t.name}</td>
                <td className="py-1 pr-3 text-right font-mono">{num(t.count)}</td>
                <td className="py-1 pr-3 text-right font-mono">{num(t.passed)}</td>
                <td className="py-1 text-right font-mono">{t.mean == null ? "-" : t.mean.toFixed(3)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

// NewDatasetForm creates a named dataset (POST /api/obs/eval/datasets
// {name, description}). The route creates the dataset empty, or updates the
// description of one with that name; the SDK's experiments fill it. Taking a
// snapshot of recent traces into it is the CLI's `observer eval dataset
// create-from-traces`, which runs in the CLI process, not over a route.
function NewDatasetForm({ onCreated }: { onCreated: () => void }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  async function create() {
    setBusy(true);
    setMsg("");
    try {
      const out = await fetchJSON<{ id: string; name: string }>("/api/obs/eval/datasets", undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify({ name: name.trim(), description: description.trim() }),
      });
      setMsg(`Dataset ${out.name} (id ${out.id}) is ready.`);
      setName("");
      setDescription("");
      onCreated();
    } catch (e) {
      setMsg(apiReason(e));
    } finally {
      setBusy(false);
    }
  }
  if (!open) {
    return (
      <Button size="sm" onClick={() => setOpen(true)}>
        New dataset
      </Button>
    );
  }
  return (
    <div className="flex flex-wrap items-end gap-2">
      <Input label="Name" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} className="w-44" />
      <Input label="Description" value={description} onChange={(e) => setDescription(e.target.value)} className="w-56" />
      <Button size="sm" variant="primary" loading={busy} disabled={busy || name.trim() === ""} onClick={() => void create()}>
        Create
      </Button>
      <Button size="sm" variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
        Cancel
      </Button>
      {msg && (
        <span role="status" className="w-full text-[11px] text-fg-3">
          {msg}
        </span>
      )}
    </div>
  );
}
