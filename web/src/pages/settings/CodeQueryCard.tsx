import { useState, type ReactNode } from "react";
import { Play } from "lucide-react";
import { Button, ChartShell, Input, Select, Table, Toggle } from "@/components/primitives";
import { apiReason, fetchJSON, type QueryParams } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { INDEX_STATUS_PATH, type IndexStatusReply } from "@/lib/cliTwins";
import {
  CODE_ARCHITECTURE_PATH,
  CODE_DEADCODE_PATH,
  CODE_EXPLAIN_PATH,
  CODE_IMPACT_PATH,
  CODE_QUERY_PATH,
  CODE_RELATED_PATH,
  CODE_SEARCH_PATH,
  CODE_SIMILAR_PATH,
  CODE_SURFACES_PATH,
  type CodeArchitectureReply,
  type CodeDeadReply,
  type CodeExplainReply,
  type CodeQueryReply,
  type CodeSurfacesReply,
  type CodeSymbol,
  type CodeSymbolsReply,
} from "@/lib/codeQuery";

// CodeQueryCard - Settings > code intelligence: ask the code index a
// question. The web twin of the `observer codeintel` read verbs (search,
// related, similar, explain, architecture, deadcode, impact, query,
// surfaces; T18.3): each runs the same function as the verb. Renders nothing
// when the routes are not served or nothing is indexed.

type Kind = "search" | "related" | "similar" | "explain" | "architecture" | "deadcode" | "impact" | "query";

// What each kind asks for.
const NEEDS: Record<Kind, { project?: boolean; file?: boolean; symbol?: boolean; text?: string }> = {
  search: { project: true, text: "Search for" },
  related: { file: true, symbol: true },
  similar: { file: true, symbol: true },
  explain: { file: true },
  architecture: { project: true },
  deadcode: { project: true },
  impact: { project: true, text: "Symbols (comma separated)" },
  query: { project: true, text: "Cypher query" },
};

const EXPLAIN_DESC = "Indexed symbols and spans of one file, and what aggressive compression would collapse.";

type Result =
  | { kind: "symbols"; data: CodeSymbolsReply }
  | { kind: "dead"; data: CodeDeadReply }
  | { kind: "arch"; data: CodeArchitectureReply }
  | { kind: "query"; data: CodeQueryReply }
  | { kind: "explain"; data: CodeExplainReply };

export function CodeQueryCard() {
  const surfaces = useApi<CodeSurfacesReply>(CODE_SURFACES_PATH);
  const status = useApi<IndexStatusReply>(INDEX_STATUS_PATH);
  const [kind, setKind] = useState<Kind>("search");
  const [project, setProject] = useState("");
  const [file, setFile] = useState("");
  const [symbol, setSymbol] = useState("");
  const [text, setText] = useState("");
  const [allProjects, setAllProjects] = useState(false);
  const [includeExported, setIncludeExported] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [result, setResult] = useState<Result | null>(null);

  if (!surfaces.data || !status.data || status.data.projects.length === 0) return null;
  const projects = status.data.projects.map((p) => p.project);
  const proj = project || projects[0];
  const needs = NEEDS[kind];
  const desc = new Map(surfaces.data.surfaces.map((s) => [s.name, s.description]));
  const options = (Object.keys(NEEDS) as Kind[]).map((k) => ({ value: k, label: k }));

  const missing =
    (needs.file && !file.trim()) || (needs.symbol && !symbol.trim()) || (needs.text !== undefined && !text.trim());

  async function run() {
    setBusy(true);
    setErr("");
    setResult(null);
    try {
      const p: QueryParams = { path: proj };
      switch (kind) {
        case "search": {
          const q: QueryParams = allProjects ? { q: text, all: "1" } : { q: text, path: proj };
          setResult({ kind: "symbols", data: await fetchJSON<CodeSymbolsReply>(CODE_SEARCH_PATH, q) });
          break;
        }
        case "related":
          setResult({ kind: "symbols", data: await fetchJSON<CodeSymbolsReply>(CODE_RELATED_PATH, { file, symbol }) });
          break;
        case "similar":
          setResult({ kind: "symbols", data: await fetchJSON<CodeSymbolsReply>(CODE_SIMILAR_PATH, { file, symbol }) });
          break;
        case "impact":
          setResult({ kind: "symbols", data: await fetchJSON<CodeSymbolsReply>(CODE_IMPACT_PATH, { ...p, symbol: text }) });
          break;
        case "explain":
          setResult({ kind: "explain", data: await fetchJSON<CodeExplainReply>(CODE_EXPLAIN_PATH, { file }) });
          break;
        case "architecture":
          setResult({ kind: "arch", data: await fetchJSON<CodeArchitectureReply>(CODE_ARCHITECTURE_PATH, p) });
          break;
        case "deadcode":
          setResult({
            kind: "dead",
            data: await fetchJSON<CodeDeadReply>(CODE_DEADCODE_PATH, { ...p, include_exported: includeExported ? "1" : undefined }),
          });
          break;
        case "query":
          setResult({ kind: "query", data: await fetchJSON<CodeQueryReply>(CODE_QUERY_PATH, { ...p, cypher: text }) });
          break;
      }
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <ChartShell title="Code explorer" sub="Ask the code index about an indexed project. Read only.">
      <div className="space-y-2 p-1 text-[11px]">
        <div className="flex flex-wrap items-end gap-2">
          <div className="w-[150px]">
            <Select
              label="Ask"
              value={kind}
              options={options}
              onChange={(e) => {
                setKind(e.target.value as Kind);
                setResult(null);
                setErr("");
              }}
            />
          </div>
          {needs.project && !(kind === "search" && allProjects) && (
            <div className="min-w-[240px] flex-1">
              <Select label="Project" mono value={proj} options={projects} onChange={(e) => setProject(e.target.value)} />
            </div>
          )}
          {needs.file && (
            <div className="min-w-[240px] flex-1">
              <Input
                label="File"
                mono
                placeholder={`${proj}/path/to/file`}
                value={file}
                onChange={(e) => setFile(e.target.value)}
              />
            </div>
          )}
          {needs.symbol && (
            <div className="w-[180px]">
              <Input label="Symbol" mono value={symbol} onChange={(e) => setSymbol(e.target.value)} />
            </div>
          )}
        </div>
        <p className="text-fg-3">{kind === "explain" ? EXPLAIN_DESC : desc.get(kind)}</p>
        {needs.text !== undefined && (
          <Input
            label={needs.text}
            mono
            placeholder={kind === "query" ? 'MATCH (a)-[:CALLS]->(b) WHERE a.name = "Run" RETURN b.name, b.file LIMIT 10' : undefined}
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !missing && !busy) void run();
            }}
          />
        )}
        <div className="flex flex-wrap items-center gap-3">
          {kind === "search" && <Toggle on={allProjects} onChange={setAllProjects} label="All projects" />}
          {kind === "deadcode" && <Toggle on={includeExported} onChange={setIncludeExported} label="Include exported" />}
          <Button size="sm" variant="secondary" iconLeft={Play} loading={busy} disabled={Boolean(missing)} onClick={() => void run()}>
            Run
          </Button>
        </div>
        {err && (
          <p role="alert" className="text-danger">
            {err}
          </p>
        )}
        {result && <ResultView r={result} />}
      </div>
    </ChartShell>
  );
}

function Note({ note }: { note?: string }) {
  return note ? <p className="text-fg-3">Note: {note}</p> : null;
}

function Grid({ cols, children }: { cols: string[]; children: ReactNode }) {
  return (
    <Table
      size="sm"
      maxHeight={320}
      stickyHead
      head={
        <tr>
          {cols.map((c) => (
            <th key={c} className="py-1 pr-2 font-medium">
              {c}
            </th>
          ))}
        </tr>
      }
    >
      {children}
    </Table>
  );
}

const cell = "break-all py-1 pr-2";

function SymbolRows({ rows }: { rows: CodeSymbol[] }) {
  return (
    <Grid cols={["Kind", "Name", "File", "Line"]}>
      {rows.map((s, i) => (
        <tr key={`${s.ID}:${i}`} className="border-t border-line-1 text-fg-2">
          <td className={cell}>{s.Kind}</td>
          <td className={`${cell} font-mono`} title={s.FQN}>
            {s.Name}
          </td>
          <td className={`${cell} font-mono`}>{s.File}</td>
          <td className={cell}>{s.StartLine}</td>
        </tr>
      ))}
    </Grid>
  );
}

function ResultView({ r }: { r: Result }) {
  switch (r.kind) {
    case "symbols":
      if (r.data.found === false) return <p className="text-fg-2">Symbol not found in that file. Is the project indexed?</p>;
      return (
        <>
          <Note note={r.data.note} />
          {r.data.results.length === 0 ? <p className="text-fg-2">No results.</p> : <SymbolRows rows={r.data.results} />}
        </>
      );
    case "dead":
      return (
        <>
          <Note note={r.data.note} />
          {r.data.results.length === 0 ? (
            <p className="text-fg-2">No dead-code candidates.</p>
          ) : (
            <Grid cols={["Kind", "Name", "File", "Line", "Why"]}>
              {r.data.results.map((d, i) => (
                <tr key={`${d.ID}:${i}`} className="border-t border-line-1 text-fg-2">
                  <td className={cell}>{d.Kind}</td>
                  <td className={`${cell} font-mono`}>{d.Name}</td>
                  <td className={`${cell} font-mono`}>{d.File}</td>
                  <td className={cell}>{d.StartLine}</td>
                  <td className={cell}>{d.Reason}</td>
                </tr>
              ))}
            </Grid>
          )}
        </>
      );
    case "arch": {
      const a = r.data.architecture;
      return (
        <>
          <Note note={r.data.note} />
          <p className="text-fg-2">
            {a.TotalNodes} symbols · {a.TotalEdges} resolved calls · {a.Communities?.length ?? 0} communities
          </p>
          <Grid cols={["Directory", "Symbols", "Internal", "Outbound", "Inbound"]}>
            {(a.Dirs ?? []).map((d) => (
              <tr key={d.Dir} className="border-t border-line-1 text-fg-2">
                <td className={`${cell} font-mono`}>{d.Dir}</td>
                <td className={cell}>{d.Symbols}</td>
                <td className={cell}>{d.Internal}</td>
                <td className={cell}>{d.Outbound}</td>
                <td className={cell}>{d.Inbound}</td>
              </tr>
            ))}
          </Grid>
        </>
      );
    }
    case "query":
      return (
        <>
          <Note note={r.data.note} />
          {r.data.columns.length > 0 && (
            <Grid cols={r.data.columns}>
              {r.data.rows.map((row, i) => (
                <tr key={i} className="border-t border-line-1 text-fg-2">
                  {row.map((c, j) => (
                    <td key={j} className={`${cell} font-mono`}>
                      {c}
                    </td>
                  ))}
                </tr>
              ))}
            </Grid>
          )}
          <p className="text-fg-3">{r.data.rows.length} rows</p>
        </>
      );
    case "explain": {
      const x = r.data;
      if (!x.supported) return <p className="text-fg-2">Unsupported file type. It is not indexed.</p>;
      return (
        <>
          <p className="text-fg-2">
            Language {x.language} · exact spans {x.exact_spans ? "yes" : "no"} · collapsible {x.collapsible ? "yes" : "no"}
          </p>
          {x.symbols.length === 0 ? (
            <p className="text-fg-2">No symbols indexed for this file.</p>
          ) : (
            <Grid cols={["Kind", "Name", "Lines", "Would collapse"]}>
              {x.symbols.map((s, i) => (
                <tr key={`${s.name}:${i}`} className="border-t border-line-1 text-fg-2">
                  <td className={cell}>{s.kind}</td>
                  <td className={`${cell} font-mono`}>{s.name}</td>
                  <td className={cell}>{s.lines}</td>
                  <td className={cell}>{s.would_collapse ? "yes" : "no"}</td>
                </tr>
              ))}
            </Grid>
          )}
        </>
      );
    }
  }
}
