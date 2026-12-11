import { useState } from "react";
import { Button, Card, ConfirmButton, Table } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";
import type { SecurityProject } from "@/lib/codeSecurity";

// Two per-project cards under Code security > Baselines (T18 web twins):
//
//   HistoryScanCard is `observer security scan history <project>`: POST
//   /api/security/scan-history {project: <root hash>} scans the newest
//   commits of HEAD for secrets, one commit at a time, with a 30-second
//   deadline; every hit is recorded as a finding.
//
//   EditorFindingsCard is `observer security editor <root>`: GET
//   /api/security/editor?root=<abs> is what the editor integration reads, the
//   open findings with a file and line in that checkout (a linked worktree
//   reads its main checkout's too).

type HistoryResult = { commits: number; unknown: number; remaining: number; hits: number; new_findings: number };

export function HistoryScanCard({ project }: { project: string }) {
  const [busy, setBusy] = useState(false);
  const [out, setOut] = useState<{ history: HistoryResult; complete: boolean } | null>(null);
  const [err, setErr] = useState("");
  async function scan() {
    setBusy(true);
    setErr("");
    setOut(null);
    try {
      setOut(
        await fetchJSON<{ history: HistoryResult; complete: boolean }>("/api/security/scan-history", undefined, {
          method: "POST",
          headers: await localConfirmHeaders(),
          body: JSON.stringify({ project }),
        }),
      );
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }
  const h = out?.history;
  return (
    <Card
      title="Scan git history for secrets"
      sub="Reads the newest commits of this project one by one (for up to 30 seconds), so a secret that was added and later removed is still found. Each hit becomes a finding."
    >
      <div className="grid gap-2 text-[13px]">
        <div>
          <ConfirmButton
            size="sm"
            variant="secondary"
            confirmLabel="Scan now?"
            armedNote="Runs git on this machine for up to 30 seconds and records what it finds."
            loading={busy}
            disabled={busy || !project}
            onConfirm={() => void scan()}
          >
            Scan history
          </ConfirmButton>
        </div>
        {h && (
          <p className="m-0 text-fg-2">
            {fmtInt(h.commits)} commits read, {fmtInt(h.hits)} secret hits, {fmtInt(h.new_findings)} new findings.
            {!out?.complete && ` Not complete: ${fmtInt(h.unknown)} commits could not be judged and ${fmtInt(h.remaining)} were not reached.`}
          </p>
        )}
        {err && <p className="m-0 text-danger">{err}</p>}
      </div>
    </Card>
  );
}

type EditorFinding = {
  id: string;
  rule_id: string;
  severity: string;
  rel_path: string;
  start_line: number;
  message: string;
  fix_hint: string;
};

type EditorResponse = { project_root: string; findings: EditorFinding[] };

export function EditorFindingsCard({ project }: { project: SecurityProject | undefined }) {
  const [open, setOpen] = useState(false);
  const root = project?.root_path ?? "";
  const q = useApi<EditorResponse>(open && root ? "/api/security/editor" : null, { root }, [open, root]);
  if (!root) return null;
  const rows = q.data?.findings ?? [];
  return (
    <Card
      title="Editor view"
      sub="The open findings your editor shows for this checkout, by file and line."
      actions={
        <Button size="sm" variant="ghost" onClick={() => setOpen((v) => !v)}>
          {open ? "Hide" : "Show"}
        </Button>
      }
    >
      {open && (
        <ChartState
          kind="table"
          loading={q.loading && !q.data}
          stale={q.isStale}
          onRetry={q.reload}
          error={q.error}
          denied={q.denied}
          empty={!q.loading && rows.length === 0}
          emptyHint="No open findings with a file and line in this checkout."
        >
          <Table
            minWidth={620}
            head={
              <tr>
                <th className="pb-1.5 pr-3 font-semibold">Where</th>
                <th className="pb-1.5 pr-3 font-semibold">Severity</th>
                <th className="pb-1.5 font-semibold">Finding</th>
              </tr>
            }
          >
            {rows.map((f) => (
              <tr key={f.id} className="border-t border-line-1 align-top text-[12px]">
                <td className="py-1.5 pr-3 font-mono text-fg-1">
                  {f.rel_path}:{f.start_line}
                </td>
                <td className="py-1.5 pr-3 text-fg-2">{f.severity}</td>
                <td className="py-1.5 text-fg-2">
                  {f.message}
                  <span className="ml-1 font-mono text-[11px] text-fg-3">{f.rule_id}</span>
                </td>
              </tr>
            ))}
          </Table>
        </ChartState>
      )}
    </Card>
  );
}
