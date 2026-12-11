import { useState } from "react";
import { ChartShell } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { ROUTING_BENCHMARK_CHECK_PATH, type BenchmarkCheckReply } from "@/lib/cliTwinsMisc";

// BenchmarkCheckCard - Routing > Policy "Check a benchmark file": the web
// twin of `observer routing import-benchmark <file>` (T18.3). Pick a
// RouterBench/RouterEval coding-score file; the browser reads it and the
// daemon validates it with the verb's own check and lists the tier each model
// would get. A dry run: to use it, add the file to [routing] benchmark_files.

const MAX_BYTES = 2 * 1024 * 1024;

export function BenchmarkCheckCard() {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [out, setOut] = useState<BenchmarkCheckReply | null>(null);

  async function check(file: File | undefined) {
    if (!file) return;
    setErr("");
    setOut(null);
    if (file.size > MAX_BYTES) {
      setErr("The file is larger than 2 MiB.");
      return;
    }
    setBusy(true);
    try {
      const content = await file.text();
      setOut(await postTwin<BenchmarkCheckReply>(ROUTING_BENCHMARK_CHECK_PATH, { name: file.name, content }));
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <ChartShell title="Check a benchmark file" sub="See the tier each model would get from a coding-score file. Nothing changes until you add the file to the benchmark files list in the routing settings.">
      <div className="space-y-2 p-1 text-[12px]">
        <input
          type="file"
          accept=".json,application/json"
          disabled={busy}
          aria-label="Benchmark file"
          className="text-[11.5px] text-fg-2"
          onChange={(e) => {
            void check(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
        {busy && <p className="text-fg-3">Checking...</p>}
        {err && (
          <p role="alert" className="text-danger">
            {err}
          </p>
        )}
        {out && (
          <div className="space-y-1">
            <p className="text-fg-1">
              {out.name ? `${out.name}: ` : ""}valid, {out.provenance}.
            </p>
            {out.placements.length === 0 ? (
              <p className="text-fg-3">It places no model.</p>
            ) : (
              <ul className="font-mono text-[11px] text-fg-2">
                {out.placements.map((p) => (
                  <li key={p.model}>
                    {p.model} {"->"} {p.tier}
                  </li>
                ))}
              </ul>
            )}
            <p className="text-[11px] text-fg-3">{out.note}</p>
          </div>
        )}
      </div>
    </ChartShell>
  );
}
