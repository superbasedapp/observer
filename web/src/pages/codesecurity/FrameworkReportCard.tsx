import { useState } from "react";
import { Card, Pill, Select } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { SECURITY_REPORT_PATH, type FrameworkReport } from "@/lib/securityTwins";

// FrameworkReportCard - the web twin of `observer security report` (T18.3):
// which of Observer's controls address the framework ids of the security
// plan (OWASP Agentic Top 10, OWASP LLM Top 10, MITRE ATLAS) and whether they
// are built into this binary and selected here. Observer's own mapping, in
// its own words: not the frameworks' text and not a compliance claim. It
// reads the config only and runs nothing. The Coverage tab shows it as
// "Framework mapping" (audit P2-1: it moved off the Overview); the title is
// the caller's.
//
// Working surface: calm register, zero delight elements.

const STATUS: Record<string, ["success" | "warn" | "neutral" | "danger", string]> = {
  covered: ["success", "covered"],
  partial: ["warn", "partial"],
  not_selected: ["neutral", "not selected"],
  not_built: ["neutral", "not built"],
};

/** FrameworkReportCard is the mapping card; title defaults to "Framework coverage". */
export function FrameworkReportCard({ title = "Framework coverage" }: { title?: string } = {}) {
  const [framework, setFramework] = useState("all");
  const report = useApi<FrameworkReport>(SECURITY_REPORT_PATH, { framework }, [framework]);
  const d = report.data;
  if (!d?.rows) return null;
  let last = "";
  return (
    <Card
      title={title}
      sub="Observer's mapping of its controls to the security frameworks, on this machine. Not the frameworks' text and not a compliance claim."
      actions={
        <div className="w-48">
          <Select
            aria-label="Framework"
            value={framework}
            onChange={(e) => setFramework(e.target.value)}
            options={[{ value: "all", label: "All frameworks" }, ...d.frameworks.map((f) => ({ value: f, label: f }))]}
          />
        </div>
      }
    >
      <div className="space-y-1 text-[12.5px]" data-testid="framework-report">
        {d.rows.map((r) => {
          const head = r.framework !== last ? r.framework : null;
          last = r.framework;
          const [tone, word] = STATUS[r.status] ?? ["neutral", r.status];
          return (
            <div key={`${r.framework}-${r.id}`}>
              {head && <p className="m-0 mt-2 font-medium text-fg-1">{head}</p>}
              <div className="flex flex-wrap items-center gap-2">
                <span className="w-24 font-mono">{r.id}</span>
                <Pill variant={tone}>{word}</Pill>
                <span className="text-fg-3">{r.scope}</span>
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}
