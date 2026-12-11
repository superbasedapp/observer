import { useState } from "react";
import { Button, Tooltip } from "@/components/primitives";
import { SECURITY_EXPORT_PATH, saveText } from "@/lib/securityTwins";

// SarifExportButton - the web twin of `observer security export --format
// sarif` (T18.3): the local findings as SARIF 2.1.0 that GitHub code scanning
// accepts, with Observer's lineage in each result and never any evidence.
// It takes the Findings tab's status filter and, when one project is
// filtered, that project; at most 1000 findings, like the verb.
//
// Working surface: calm register, zero delight elements.

/** sarifExportParams are the route's query for the tab's filters. */
export function sarifExportParams(status: string, projects: string[]): Record<string, string> {
  const q: Record<string, string> = { format: "sarif", status };
  if (projects.length === 1) q.project = projects[0];
  return q;
}

export function SarifExportButton({ status, projects }: { status: string; projects: string[] }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function download() {
    setBusy(true);
    setErr(null);
    try {
      const res = await fetch(`${SECURITY_EXPORT_PATH}?${new URLSearchParams(sarifExportParams(status, projects))}`);
      const text = await res.text();
      if (!res.ok) {
        let msg = text.trim();
        try {
          msg = (JSON.parse(text) as { error?: string }).error || msg;
        } catch {
          // plain text
        }
        throw new Error(msg || `HTTP ${res.status}`);
      }
      saveText(text, "observer-findings.sarif", "application/sarif+json");
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const button = (
    <Button size="sm" variant="secondary" disabled={busy} onClick={() => void download()} data-testid="sarif-export">
      {busy ? "Exporting..." : "Export SARIF"}
    </Button>
  );
  if (!err) return button;
  return (
    <span className="inline-flex items-center gap-1.5">
      {button}
      <Tooltip content={err}>
        <span className="text-[11.5px] text-danger">not exported</span>
      </Tooltip>
    </span>
  );
}
