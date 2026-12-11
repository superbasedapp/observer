import { useState } from "react";
import { Play } from "lucide-react";
import { Button, ChartShell, Input, Select, Textarea } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { EVAL_SCORERS_PATH, postTwin } from "@/lib/cliTwins";
import { EVAL_FROM_TRACES_PATH, EVAL_RUN_PATH, type EvalFromTracesReply, type EvalRunReply } from "@/lib/cliTwinsEvalobs";

// EvalRunCard - AI Apps > Evals: score a dataset with the built-in scorers,
// the web twin of `observer eval run` (and `observer obs eval run`), T18.3.
// The daemon runs the same scoring the verb runs and keeps the run, so it
// shows up under Runs. An llm_judge scorer makes one judge call per item.

export function EvalRunCard({ datasets, onRan }: { datasets: string[]; onRan: () => void }) {
  const scorers = useApi<{ scorers: string[] }>(EVAL_SCORERS_PATH);
  const names = scorers.data?.scorers ?? [];
  const [dataset, setDataset] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [runName, setRunName] = useState("");
  const [judgePrompt, setJudgePrompt] = useState("");
  const [judgeModel, setJudgeModel] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const chosen = dataset || datasets[0] || "";
  const judge = picked.includes("llm_judge");

  function toggle(n: string) {
    setPicked((p) => (p.includes(n) ? p.filter((x) => x !== n) : [...p, n]));
  }

  async function run() {
    setBusy(true);
    setNote("");
    try {
      const r = await postTwin<EvalRunReply>(EVAL_RUN_PATH, {
        dataset: chosen,
        scorers: picked,
        name: runName.trim(),
        judge_prompt: judge ? judgePrompt : "",
        judge_model: judge ? judgeModel.trim() : "",
      });
      setNote(`Run ${r.run_id} on ${r.dataset}: ${r.passed}/${r.total} passed (${Math.round(r.pass_rate * 100)}%), mean score ${r.mean_score.toFixed(3)}.`);
      onRan();
    } catch (e) {
      setNote(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  if (datasets.length === 0 || names.length === 0) return null;
  return (
    <ChartShell title="Score a dataset" sub="Runs the chosen scorers over every item and saves the run.">
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <div className="flex flex-wrap items-end gap-2">
          <Select label="Dataset" value={chosen} onChange={(e) => setDataset(e.target.value)} options={datasets} className="w-56" />
          <Input label="Run name (optional)" value={runName} maxLength={120} onChange={(e) => setRunName(e.target.value)} className="w-48" />
        </div>
        <fieldset className="flex flex-wrap gap-3">
          <legend className="mb-1 text-fg-3">Scorers</legend>
          {names.map((n) => (
            <label key={n} className="inline-flex items-center gap-1.5 font-mono">
              <input type="checkbox" checked={picked.includes(n)} onChange={() => toggle(n)} />
              {n}
            </label>
          ))}
        </fieldset>
        {judge && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[260px] flex-1">
              <Textarea
                label="Judge prompt"
                help="Use {{input}}, {{output}} and {{reference}}."
                rows={3}
                value={judgePrompt}
                onChange={(e) => setJudgePrompt(e.target.value)}
              />
            </div>
            <Input label="Judge model (optional)" value={judgeModel} onChange={(e) => setJudgeModel(e.target.value)} className="w-48" mono />
          </div>
        )}
        <Button size="sm" variant="primary" iconLeft={Play} loading={busy} disabled={busy || !chosen || picked.length === 0} onClick={() => void run()}>
          Run
        </Button>
        {note && (
          <p role="status" className="text-fg-2">
            {note}
          </p>
        )}
      </div>
    </ChartShell>
  );
}

// FromTracesForm - snapshot recent LLM spans into a dataset: the web twin of
// `observer eval dataset create-from-traces` (T18.3).
export function FromTracesForm({ onCreated }: { onCreated: () => void }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [limit, setLimit] = useState("200");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  async function create() {
    setBusy(true);
    setMsg("");
    try {
      const r = await postTwin<EvalFromTracesReply>(EVAL_FROM_TRACES_PATH, {
        name: name.trim(),
        description: description.trim(),
        limit: Number(limit) || 200,
      });
      setMsg(`Dataset ${r.name} (id ${r.id}): ${r.added} new item(s) added.`);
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
        From recent traces
      </Button>
    );
  }
  return (
    <div className="flex flex-wrap items-end gap-2">
      <Input label="Name" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} className="w-44" />
      <Input label="Description" value={description} onChange={(e) => setDescription(e.target.value)} className="w-48" />
      <Input label="Spans" type="number" min={1} max={10000} value={limit} onChange={(e) => setLimit(e.target.value)} className="w-24" />
      <Button size="sm" variant="primary" loading={busy} disabled={busy || name.trim() === ""} onClick={() => void create()}>
        Snapshot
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
