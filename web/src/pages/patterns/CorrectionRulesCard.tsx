import { useState } from "react";
import { Button, ChartShell, ConfirmButton, Select } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { postTwin } from "@/lib/cliTwins";
import { LEARN_PATH, type LearnReply } from "@/lib/cliTwinsEvalobs";

// CorrectionRulesCard - Patterns: correction rules derived from failures an
// agent later recovered from (same command, next success, the files edited in
// between). The web twin of `observer learn` (T18.3): Find rules is the
// verb's dry run; Write puts them in a managed block of the project's
// instruction file (`--apply --target`), keeping everything outside the
// markers. Writing needs a project picked in the filter.

type Target = "claude" | "agents" | "cursor" | "all";

export function CorrectionRulesCard({ projectRoot }: { projectRoot: string }) {
  const [target, setTarget] = useState<Target>("claude");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [res, setRes] = useState<LearnReply | null>(null);

  async function go(apply: boolean) {
    setBusy(apply ? "write" : "find");
    setErr("");
    try {
      setRes(await postTwin<LearnReply>(LEARN_PATH, { project: projectRoot, apply, targets: [target] }));
    } catch (e) {
      setRes(null);
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  return (
    <ChartShell
      title="Correction rules"
      sub={
        projectRoot
          ? `Commands that failed and then worked in ${projectRoot}, and what was edited in between.`
          : "Commands that failed and then worked, and what was edited in between. Pick a project in the filter to write them."
      }
    >
      <div className="space-y-2 p-1 text-[11px] text-fg-2">
        <div className="flex flex-wrap items-end gap-2">
          <Button size="sm" variant="secondary" loading={busy === "find"} disabled={!!busy} onClick={() => void go(false)}>
            Find rules
          </Button>
          <Select
            label="Write to"
            value={target}
            onChange={(e) => setTarget(e.target.value as Target)}
            options={[
              { value: "claude", label: "CLAUDE.md" },
              { value: "agents", label: "AGENTS.md" },
              { value: "cursor", label: ".cursorrules" },
              { value: "all", label: "All three" },
            ]}
            className="w-36"
          />
          <ConfirmButton
            size="sm"
            variant="secondary"
            loading={busy === "write"}
            disabled={!!busy || !projectRoot}
            confirmLabel="Write rules?"
            armedNote="Rewrites the managed rules block in the file. Text outside the block is kept."
            onConfirm={() => void go(true)}
          >
            Write
          </ConfirmButton>
        </div>
        {err && (
          <p role="status" className="text-danger">
            {err}
          </p>
        )}
        {res && (
          <div role="status" className="space-y-1">
            {res.rules.length === 0 ? (
              <p>No recovery patterns yet.</p>
            ) : (
              <ul className="space-y-0.5">
                {res.rules.map((r, i) => (
                  <li key={i}>
                    <span className="font-mono text-fg-1">{r.command_summary}</span> ({r.error_category || "?"}): {r.failure_count} failed,{" "}
                    {r.recovery_count} recovered
                    {r.edited_files?.length ? <> · edits {r.edited_files.join(", ")}</> : null}
                  </li>
                ))}
              </ul>
            )}
            {!res.applied && res.targets && res.rules.length > 0 && <p className="text-fg-3">Write would update {res.targets.join(", ")}.</p>}
            {res.written?.map((w) => (
              <p key={w.path}>
                {w.path}: {w.changed ? "updated" : "unchanged"}
              </p>
            ))}
            {res.error && <p className="text-danger">{res.error}</p>}
          </div>
        )}
      </div>
    </ChartShell>
  );
}
