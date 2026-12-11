import { useState } from "react";
import { Button, ChartShell, Input, Table } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import { fmtCostFine } from "@shared/lib/format";
import { MODEL_VALUE_PATH, type ModelValueReply } from "@/lib/cliTwinsEvalobs";

// ModelValueCard - Routing > Overview: the Model Value Report, observed
// cost, latency and outcomes per model and turn kind, with the deltas against
// the highest-tier baseline. The web twin of `observer model-value` (T18.3):
// the same report the verb prints. It loads on demand (it reads every turn in
// the window). Under the token-usage display the dollar fields are left out.

export function ModelValueCard() {
  const [days, setDays] = useState("30");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [rep, setRep] = useState<ModelValueReply | null>(null);

  async function load() {
    setBusy(true);
    setErr("");
    try {
      setRep(await fetchJSON<ModelValueReply>(MODEL_VALUE_PATH, { days: Number(days) || 30 }));
    } catch (e) {
      setRep(null);
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  const cells = rep?.global_cells ?? [];
  const deltas = (rep?.deltas ?? []).filter((d) => !d.project_id);
  return (
    <ChartShell title="Model value report" sub="What each model cost and how its turns went, per kind of turn. Correlational, not causal.">
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <div className="flex flex-wrap items-end gap-2">
          <Input label="Days" type="number" min={1} max={365} value={days} onChange={(e) => setDays(e.target.value)} className="w-24" />
          <Button size="sm" variant="secondary" loading={busy} onClick={() => void load()}>
            {rep ? "Reload" : "Load report"}
          </Button>
        </div>
        {err && (
          <p role="status" className="text-danger">
            {err}
          </p>
        )}
        {rep && (
          <>
            <p className="text-fg-3">{rep.caveat}</p>
            {cells.length === 0 ? (
              <p>No turns in the last {rep.window_days} days.</p>
            ) : (
              <Table
                head={
                  <tr className="text-left text-fg-3">
                    <th className="py-1 pr-2">Kind</th>
                    <th className="py-1 pr-2">Model</th>
                    <th className="py-1 pr-2 text-right">Turns</th>
                    {cells.some((c) => c.cost_per_turn_usd !== undefined) && <th className="py-1 pr-2 text-right">$/turn</th>}
                    <th className="py-1 pr-2 text-right">p50 ms</th>
                    <th className="py-1 pr-2 text-right">Errors</th>
                    <th className="py-1 text-right">Tool fails</th>
                  </tr>
                }
              >
                  {cells.map((c) => (
                    <tr key={`${c.turn_kind}/${c.model}`} className="border-b border-line-1 last:border-0">
                      <td className="py-1 pr-2">{c.turn_kind}</td>
                      <td className="py-1 pr-2 font-mono">{c.model}</td>
                      <td className="py-1 pr-2 text-right">{c.turns}</td>
                      {c.cost_per_turn_usd !== undefined && <td className="py-1 pr-2 text-right font-mono">{fmtCostFine(c.cost_per_turn_usd)}</td>}
                      <td className="py-1 pr-2 text-right">{c.latency_p50_ms}</td>
                      <td className="py-1 pr-2 text-right">{(c.error_rate * 100).toFixed(1)}%</td>
                      <td className="py-1 text-right">{(c.tool_failure_rate * 100).toFixed(1)}%</td>
                    </tr>
                  ))}
              </Table>
            )}
            {deltas.length > 0 && (
              <ul className="space-y-0.5">
                {deltas.map((d) => (
                  <li key={`${d.turn_kind}/${d.baseline_model}/${d.candidate_model}`}>
                    <span className="text-fg-3">{d.turn_kind}:</span> <span className="font-mono">{d.candidate_model}</span> vs{" "}
                    <span className="font-mono">{d.baseline_model}</span> - {d.verdict}
                    {d.verdict_basis ? ` (${d.verdict_basis})` : ""}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </div>
    </ChartShell>
  );
}
