import { useState } from "react";
import { SegmentedControl } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";

// CodexSupportCard - Settings > Connected tools > "Codex support": the web
// twin of `observer codex-support` (T18). Read-only: what Observer captures
// from Codex in the chosen window (GET /api/codex/support?days=N), the auth
// mode it detected, how many API turns it could link to a session, and the
// next step it recommends.

type CodexSupport = {
  has_activity: boolean;
  auth_mode?: string;
  session_count: number;
  token_row_count: number;
  linked_api_turn_count: number;
  unlinked_api_turn_count: number;
  mode: string;
  compression_mode: string;
  headline: string;
  summary: string;
  recommended_action?: string;
};

const WINDOWS = [
  { value: "7", label: "7 days" },
  { value: "30", label: "30 days" },
  { value: "0", label: "All time" },
] as const;

type Win = (typeof WINDOWS)[number]["value"];

export function CodexSupportCard() {
  const [days, setDays] = useState<Win>("30");
  const res = useApi<CodexSupport>("/api/codex/support", { days: days === "0" ? undefined : days }, [days]);
  const d = res.data;
  return (
    <div id="codex-support" className="mt-3 rounded-2 border border-line-2 bg-bg-3/40 px-3 py-3" data-testid="codex-support-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-[12.5px] font-semibold text-fg-1">Codex support</div>
        <SegmentedControl size="sm" value={days} onChange={setDays} options={WINDOWS.map((w) => ({ value: w.value, label: w.label }))} />
      </div>
      <ChartState
        loading={res.loading && !d}
        error={res.error}
        denied={res.denied}
        deniedPermission={res.deniedPermission}
        onRetry={res.reload}
        empty={false}
        height={60}
      >
        {d && (
          <div className="mt-1.5 space-y-1 text-[11.5px]">
            <p className="font-medium text-fg-1">{d.headline}</p>
            <p className="text-fg-3">{d.summary}</p>
            <dl className="grid grid-cols-2 gap-x-4 gap-y-0.5 sm:grid-cols-4">
              <Fact label="Sessions" value={fmtInt(d.session_count)} />
              <Fact label="Token rows" value={fmtInt(d.token_row_count)} />
              <Fact label="Linked API turns" value={fmtInt(d.linked_api_turn_count)} />
              <Fact label="Unlinked API turns" value={fmtInt(d.unlinked_api_turn_count)} />
              <Fact label="Mode" value={d.mode} />
              <Fact label="Compression" value={d.compression_mode} />
              {d.auth_mode && <Fact label="Sign-in" value={d.auth_mode} />}
            </dl>
            {d.recommended_action && <p className="text-fg-2">Next: {d.recommended_action}</p>}
          </div>
        )}
      </ChartState>
    </div>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-[10.5px] text-fg-3">{label}</dt>
      <dd className="truncate font-mono text-fg-1">{value}</dd>
    </div>
  );
}
