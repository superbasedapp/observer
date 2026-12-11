import { useState } from "react";
import { Download } from "lucide-react";
import { ChartShell, Input, Select } from "@/components/primitives";
import { buildUrl } from "@/lib/api";
import { EXPORT_ROWS_PATH } from "@/lib/cliTwinsEvalobs";

// RawExportCard - Settings > Storage: download raw rows (actions, sessions,
// API turns or failures) as JSON lines or CSV for your own analysis. The web
// twin of `observer export` (T18.3): the same rows the verb writes, no
// aggregation. Dollar columns follow the cost display, as the verb's do.

type Table = "actions" | "sessions" | "api_turns" | "failures";
type Format = "json" | "csv";

export function RawExportCard() {
  const [table, setTable] = useState<Table>("actions");
  const [format, setFormat] = useState<Format>("csv");
  const [days, setDays] = useState("30");
  const [project, setProject] = useState("");
  const href = buildUrl(EXPORT_ROWS_PATH, { table, format, days: Number(days) || undefined, project: project.trim() || undefined });
  return (
    <ChartShell title="Export raw rows" icon={Download} sub="Rows as stored, for a spreadsheet or your own scripts. Leave days empty for everything.">
      <div className="flex flex-wrap items-end gap-2 p-1 text-[11px]">
        <Select
          label="Table"
          value={table}
          onChange={(e) => setTable(e.target.value as Table)}
          options={[
            { value: "actions", label: "Actions" },
            { value: "sessions", label: "Sessions" },
            { value: "api_turns", label: "API turns" },
            { value: "failures", label: "Failures" },
          ]}
          className="w-36"
        />
        <Select
          label="Format"
          value={format}
          onChange={(e) => setFormat(e.target.value as Format)}
          options={[
            { value: "csv", label: "CSV" },
            { value: "json", label: "JSON lines" },
          ]}
          className="w-32"
        />
        <Input label="Days" type="number" min={0} value={days} onChange={(e) => setDays(e.target.value)} className="w-20" />
        <Input label="Project (optional)" placeholder="/absolute/path" mono value={project} onChange={(e) => setProject(e.target.value)} className="w-56" />
        <a
          href={href}
          download
          className="inline-flex items-center gap-1.5 rounded-2 border border-line-2 bg-bg-2 px-2.5 py-1.5 text-[11px] font-medium text-fg-1 hover:border-line-3"
        >
          <Download size={12} aria-hidden />
          Download
        </a>
      </div>
    </ChartShell>
  );
}
