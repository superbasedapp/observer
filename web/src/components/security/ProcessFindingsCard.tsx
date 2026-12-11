import { useState } from "react";
import { ChartShell, SegmentedControl } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { FindingsList } from "@/components/ProcessesSection";
import { fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";
import type { ProcessFinding } from "@/lib/types";

// ProcessFindingsCard - the Security page's machine-wide process findings:
// the web twin of `observer process findings` (T18). GET
// /api/process/findings?hours=N lists the observe-only findings the process
// rules raised across every session in the window (a session's own list is
// on its System tab). Identical findings fold into one row with a count.

type ProcessFindingsResponse = {
  window_hours: number;
  total: number;
  by_rule: Record<string, number>;
  by_severity: Record<string, number>;
  findings: ProcessFinding[];
};

const WINDOWS = [
  { value: "24", label: "24 h" },
  { value: "168", label: "7 days" },
  { value: "720", label: "30 days" },
] as const;

type Win = (typeof WINDOWS)[number]["value"];

export function ProcessFindingsCard() {
  const [hours, setHours] = useState<Win>("24");
  const q = useApi<ProcessFindingsResponse>("/api/process/findings", { hours }, [hours]);
  const d = q.data;
  const sev = d?.by_severity ?? {};
  return (
    <ChartShell
      title="Process findings"
      sub={
        d
          ? `${fmtInt(d.total)} in the window: ${fmtInt(sev.high ?? 0)} high, ${fmtInt(sev.warn ?? 0)} warn, ${fmtInt(sev.info ?? 0)} info. Observe only: nothing was blocked.`
          : "What the process rules noticed across every session. Observe only."
      }
      right={<SegmentedControl size="sm" value={hours} onChange={setHours} options={WINDOWS.map((w) => ({ value: w.value, label: w.label }))} />}
      stale={q.isStale}
    >
      <ChartState
        loading={q.loading && !d}
        stale={q.isStale}
        onRetry={q.reload}
        error={q.error}
        denied={q.denied}
        deniedPermission={q.deniedPermission}
        empty={!q.loading && (d?.findings.length ?? 0) === 0}
        emptyHint="No process findings in this window."
      >
        {d && <FindingsList findings={d.findings} />}
      </ChartState>
    </ChartShell>
  );
}
