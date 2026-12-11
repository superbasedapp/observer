import {
  statuslineBadge,
  statuslineButtons,
  type StatuslineStatus,
} from "@/lib/setupExtras";
import { CODE, OutcomeView, PreviewActions, SetupCardShell, useSetupFlow } from "./SetupCardParts";
import { useState } from "react";
import { Input } from "@/components/primitives";
import { fmtCost, fmtDateTime, fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";

// StatuslineCard - Settings > Connected tools "Claude Code status line".
//
// Installs or removes the "statusLine" entry in Claude Code's settings.json so
// Claude Code shows Observer's one-line cost and session summary. The daemon
// writes it through the same code as `observer init --statusline`; this card
// previews the exact change, then confirms. Removal is byte-exact and only
// ever removes an entry Observer wrote.

export function StatuslineCard({ readOnly = false }: { readOnly?: boolean }) {
  const flow = useSetupFlow<StatuslineStatus>("/api/setup/statusline");
  const { res, status: st, preview, result } = flow;

  if (res.error) {
    return (
      <SetupCardShell title="Claude Code status line" badge={{ text: "unavailable", tone: "neutral" }}>
        <p className="text-[11px] text-fg-3">
          The status line is managed from this machine only (it edits Claude Code&rsquo;s settings file).{" "}
          {res.error.message}
        </p>
      </SetupCardShell>
    );
  }
  if (!st) return null;

  const buttons = statuslineButtons(st).map((b) => ({
    label: b.label,
    onClick: () => void flow.doPreview(b.label, { action: b.action, force: b.force ?? false }),
  }));

  return (
    <SetupCardShell title="Claude Code status line" badge={statuslineBadge(st)}>
      <p className="text-[11.5px] leading-relaxed text-fg-2">
        Show Observer&rsquo;s one-line cost and session summary in Claude Code&rsquo;s own status line. Off by
        default. Nothing is written until you preview and confirm. Removing it deletes only the entry Observer
        wrote and leaves the rest of the file as it is. The same control exists on the command line as{" "}
        <code className={CODE}>observer init --statusline</code>.
      </p>
      {st.supported ? (
        <>
          {st.config_path && (
            <p className="text-[11px] text-fg-3">
              Settings file: <code className={CODE}>{st.config_path}</code>
            </p>
          )}
          {st.command && (
            <p className="text-[11px] text-fg-3">
              Runs: <code className={CODE}>{st.command}</code>
            </p>
          )}
          {st.state === "foreign" && (
            <p className="text-[11px] text-fg-3">
              Claude Code already has a status line you set up yourself. Observer leaves it alone unless you choose
              to replace it.
            </p>
          )}
          <PreviewActions buttons={buttons} flow={flow} readOnly={readOnly && preview?.request.action !== "remove"} />
          {preview && <OutcomeView out={preview.out} />}
          {result && <OutcomeView out={result} />}
          <StatuslinePreview />
        </>
      ) : (
        <p className="text-[11.5px] text-fg-3">{st.reason}</p>
      )}
    </SetupCardShell>
  );
}

// StatuslineTile is GET /api/statusline, the figures `observer statusline`
// renders in Claude Code's status line (the dollar fields are null under the
// token-usage cost display).
type StatuslineTile = {
  today_usd: number | null;
  session_usd: number | null;
  session_cache_read_share: number | null;
  generated_at: string;
  cost_display: string;
  today_tokens: number;
  session_tokens: number | null;
  grants_in_force?: number;
  messages_unread?: number;
};

// StatuslinePreview - a read-only preview of what the status line reads
// (T18 web twin of `observer statusline`): today's figure, and with a session
// id that session's. The status line program also forwards Claude Code's
// rate-limit payload to POST /api/plans/statusline; that is Claude Code's
// data passing through, so it has no control here.
function StatuslinePreview() {
  const [draft, setDraft] = useState("");
  const [session, setSession] = useState("");
  const q = useApi<StatuslineTile>("/api/statusline", { session_id: session || undefined }, [session]);
  const d = q.data;
  return (
    <div className="mt-2 rounded-2 border border-line-1 bg-bg-2 px-3 py-2 text-[11.5px]" data-testid="statusline-preview">
      <div className="mb-1 font-medium text-fg-2">Preview of what it shows</div>
      {q.error ? (
        <p className="text-fg-3">{q.error.message}</p>
      ) : !d ? (
        <p className="text-fg-3">Loading the figures...</p>
      ) : (
        <p className="font-mono text-fg-1">
          today {fmtCost(d.today_usd, d.today_tokens)}
          {session && <> | session {d.session_tokens == null ? "unknown" : fmtCost(d.session_usd, d.session_tokens)}</>}
          {session && d.session_cache_read_share != null && <> | cache {(d.session_cache_read_share * 100).toFixed(0)}%</>}
          {(d.grants_in_force ?? 0) > 0 && <> | {fmtInt(d.grants_in_force)} grants</>}
          {(d.messages_unread ?? 0) > 0 && <> | {fmtInt(d.messages_unread)} unread</>}
        </p>
      )}
      <form
        className="mt-1.5 flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setSession(draft.trim());
        }}
      >
        <Input label="Session id (optional)" value={draft} onChange={(e) => setDraft(e.target.value)} mono className="w-72" />
        <button type="submit" className="text-[11px] text-accent hover:underline">
          Show
        </button>
        {d && <span className="text-[10.5px] text-fg-4">as of {fmtDateTime(d.generated_at)}</span>}
      </form>
    </div>
  );
}
