import { useEffect, useState } from "react";
import { Button, Card, Input, Select, Toggle } from "@/components/primitives";
import { postTwin } from "@/lib/cliTwins";
import { PROVENANCE_EXPORT_PATH, isAbsPath, saveText, twinError, type ProvenanceExportReply } from "@/lib/securityTwins";

// ProvenanceExportCard - the web twin of `observer security provenance
// export` (T18.3): this node's verified AI change records for one repository
// as Agent Trace or git-ai (both pinned drafts, experimental). A record that
// does not verify is refused. With "write git notes" (git-ai only) each log
// is also written as a git note under refs/notes/ai, only in a repository
// with the notes consent and never over an existing note. The output is
// saved as a file on this machine; the export makes no network call of its
// own.
//
// Working surface: calm register, zero delight elements.

const FORMATS = [
  { value: "agent-trace", label: "Agent Trace" },
  { value: "git-ai", label: "git-ai" },
];

export function ProvenanceExportCard({ root }: { root?: string }) {
  const [dir, setDir] = useState(root ?? "");
  const [format, setFormat] = useState("agent-trace");
  const [commit, setCommit] = useState("");
  const [range, setRange] = useState("");
  const [notes, setNotes] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [log, setLog] = useState<string | null>(null);
  useEffect(() => {
    if (root) setDir(root);
  }, [root]);

  async function run() {
    if (!isAbsPath(dir)) {
      setErr("Enter the repository's full path.");
      return;
    }
    setBusy(true);
    setErr(null);
    setLog(null);
    try {
      const r = await postTwin<ProvenanceExportReply>(PROVENANCE_EXPORT_PATH, {
        dir: dir.trim(),
        format,
        commit: commit.trim() || undefined,
        range: range.trim() || undefined,
        notes: format === "git-ai" && notes,
      });
      setLog(r.log.trim());
      if (r.output) saveText(r.output, format === "git-ai" ? "provenance.git-ai.txt" : "provenance.agent-trace.json");
    } catch (e: unknown) {
      setErr(twinError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Export change records" sub="Experimental: Agent Trace or git-ai, both draft specs. Only records that verify are exported; prompts appear by id only.">
      <div className="space-y-3 text-[12.5px]" data-testid="provenance-export">
        <Input label="Repository" mono placeholder="/path/to/repo" value={dir} onChange={(e) => setDir(e.target.value)} />
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-40">
            <Select label="Format" value={format} onChange={(e) => setFormat(e.target.value)} options={FORMATS} />
          </div>
          <div className="w-48">
            <Input label="Commit (optional)" mono value={commit} onChange={(e) => setCommit(e.target.value)} />
          </div>
          <div className="w-56">
            <Input label="Range a..b (optional)" mono value={range} onChange={(e) => setRange(e.target.value)} />
          </div>
        </div>
        {format === "git-ai" && <Toggle on={notes} onChange={setNotes} label="Also write git notes (needs the notes consent)" />}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => void run()}>
            {busy ? "Exporting..." : "Export"}
          </Button>
          {err && <span className="text-danger">{err}</span>}
        </div>
        {log && <pre className="m-0 whitespace-pre-wrap rounded border border-line-2 bg-bg-2 p-2 font-mono text-[11.5px] text-fg-2">{log}</pre>}
      </div>
    </Card>
  );
}
