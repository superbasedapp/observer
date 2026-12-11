import { useState } from "react";
import { Search } from "lucide-react";
import { Button, ChartShell, Input } from "@/components/primitives";
import { ChartState } from "@/components/ChartState";
import { fmtDateTime, fmtInt } from "@/lib/format";
import { useApi } from "@/lib/useApi";

// FileStateLookup - the Actions page's "File freshness" lookup: the web twin
// of `observer file state <path>` (T18). GET /api/file/state?path=<abs> is
// what the VS Code extension's file decorations read: the last read of the
// file by any AI tool, its edits and stale re-reads in the last 24 hours, and
// the tools that touched it. The path matches the action target verbatim, so
// it is the absolute path as the tool recorded it.

type FileState = {
  path: string;
  last_read_at?: string;
  last_read_by?: string;
  edit_count_24h: number;
  stale_rereads_24h: number;
  tools_touched: string[];
};

export function FileStateLookup() {
  const [draft, setDraft] = useState("");
  const [path, setPath] = useState("");
  const q = useApi<FileState>(path ? "/api/file/state" : null, { path }, [path]);
  const d = q.data;
  return (
    <ChartShell title="File freshness" sub="Look up one file: when an AI tool last read it, its edits and stale re-reads in the last 24 hours.">
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setPath(draft.trim());
        }}
      >
        <Input
          label="Absolute file path"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="/home/me/project/src/main.go"
          mono
          className="w-full max-w-xl"
        />
        <Button type="submit" size="sm" iconLeft={Search} disabled={draft.trim() === ""}>
          Look up
        </Button>
      </form>
      {path && (
        <div className="mt-3">
          <ChartState
            loading={q.loading && !d}
            error={q.error}
            denied={q.denied}
            deniedPermission={q.deniedPermission}
            onRetry={q.reload}
            empty={false}
            height={60}
          >
            {d && (
              <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-[11.5px] sm:grid-cols-4">
                <div>
                  <dt className="text-fg-3">Last read</dt>
                  <dd className="text-fg-1">
                    {d.last_read_at ? `${fmtDateTime(d.last_read_at)}${d.last_read_by ? ` by ${d.last_read_by}` : ""}` : "never"}
                  </dd>
                </div>
                <div>
                  <dt className="text-fg-3">Edits, 24 h</dt>
                  <dd className="font-mono text-fg-1">{fmtInt(d.edit_count_24h)}</dd>
                </div>
                <div>
                  <dt className="text-fg-3">Stale re-reads, 24 h</dt>
                  <dd className="font-mono text-fg-1">{fmtInt(d.stale_rereads_24h)}</dd>
                </div>
                <div>
                  <dt className="text-fg-3">Tools, 24 h</dt>
                  <dd className="text-fg-1">{d.tools_touched.length > 0 ? d.tools_touched.join(", ") : "none"}</dd>
                </div>
              </dl>
            )}
          </ChartState>
        </div>
      )}
    </ChartShell>
  );
}
