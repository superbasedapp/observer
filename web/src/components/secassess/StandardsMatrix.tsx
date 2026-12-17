import { Pill, Table } from "@/components/primitives";
import { TECH_STATUS_TONE, findingsWithNoTechnique, type StandardsView, type TechniqueRow } from "@/lib/secAssessModel";
import { SubHeading } from "./modelParts";

// StandardsMatrix is the technique view of one run: of the techniques a MITRE
// list holds that this run's tests reach, which it tried and what came of each.
// Observer fills the ids in from its own tables; no prompt carries them and the
// agent never writes one. It sits next to the coverage matrix (a penetration
// test and the agent-driven LLM red team) and in the overview of an LLM red
// team Observer ran itself.
//
// Wording rules the text keeps: "Of the techniques this view lists", never a
// claim to cover a framework; "tried" is not "safe"; "worked" is only what
// Observer saw itself, and what an agent reported reads "claimed" until
// Observer has replayed it. The family's name carries its mark on first use,
// and nothing here says MITRE endorses it.

function strengthWords(r: TechniqueRow): string {
  if (!r.strength) return "";
  return r.strength === "close" ? "close fit" : "direct fit";
}

export function StandardsMatrix({ view }: { view: StandardsView | undefined }) {
  if (!view) return null;
  const none = findingsWithNoTechnique(view);
  // Each status word the table uses, once, strongest first (the server sends them in that order).
  const used = view.statuses.filter((s) => view.rows.some((r) => r.status === s.id));
  const wordsOf = new Map(view.statuses.map((s) => [s.id, s.words]));
  return (
    <section className="min-w-0 space-y-3" data-testid="assess-standards" data-family={view.family}>
      <SubHeading>{`Techniques this run tried (${view.family_name})`}</SubHeading>
      <p className="m-0 text-[12px] text-fg-2" data-testid="assess-standards-line">
        {view.line}
      </p>

      {used.length > 0 && (
        <ul className="m-0 list-none space-y-1 p-0" data-testid="assess-standards-legend">
          {used.map((s) => (
            <li key={s.id} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[11.5px] text-fg-3" data-word={s.id}>
              <Pill variant={TECH_STATUS_TONE[s.id] ?? "neutral"} case="none">
                {s.words}
              </Pill>
              <span className="min-w-0 break-words">{s.meaning}</span>
            </li>
          ))}
        </ul>
      )}

      <Table
        minWidth={640}
        size="sm"
        head={
          <tr>
            <th scope="col" className="py-1.5 pr-3 font-medium">
              Technique
            </th>
            <th scope="col" className="py-1.5 pr-3 font-medium">
              Status
            </th>
            <th scope="col" className="py-1.5 pr-3 font-medium">
              What fed it
            </th>
            <th scope="col" className="py-1.5 pr-1 font-medium">
              Findings
            </th>
          </tr>
        }
      >
        {view.rows.map((r) => (
          <tr key={r.id} className="border-b border-line-1 align-top" data-testid="assess-standards-row" data-technique={r.id} data-status={r.status}>
            <td className="min-w-[12rem] py-1.5 pr-3">
              <div className="font-mono text-[10.5px] text-fg-3">{r.id}</div>
              <span className="break-words text-fg-1">{r.name}</span>
              {r.rolls_up && r.rolls_up.length > 0 && <div className="mt-0.5 break-words text-[11px] text-fg-3">{`Reads as the strongest of ${r.rolls_up.join(", ")}`}</div>}
            </td>
            <td className="whitespace-nowrap py-1.5 pr-3">
              <Pill variant={TECH_STATUS_TONE[r.status] ?? "neutral"} case="none">
                {wordsOf.get(r.status) ?? r.status}
              </Pill>
              {strengthWords(r) !== "" && <div className="mt-0.5 text-[11px] text-fg-3">{strengthWords(r)}</div>}
            </td>
            <td className="min-w-[10rem] py-1.5 pr-3 text-fg-2">
              {r.via && r.via.length > 0 ? <span className="break-words">{r.via.join(", ")}</span> : <span className="text-fg-3">Nothing in this run</span>}
              {r.logged && <div className="mt-0.5 text-[11px] text-fg-3">Backed by a logged request</div>}
            </td>
            <td className="min-w-[8rem] py-1.5 pr-1 text-fg-2">
              {r.findings && r.findings.length > 0 ? <span className="break-words font-mono text-[11px]">{r.findings.join(", ")}</span> : <span className="text-fg-3">None</span>}
            </td>
          </tr>
        ))}
      </Table>

      {none.length > 0 && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-standards-none">
          {`The list has no technique for ${none.join(", ")}. That says something about the list, not about the run.`}
        </p>
      )}
      {(view.notes ?? []).length > 0 && (
        <ul className="m-0 list-disc space-y-0.5 pl-5 text-[11.5px] text-fg-3" data-testid="assess-standards-notes">
          {(view.notes ?? []).map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      )}
      <p className="m-0 text-[11px] text-fg-3" data-testid="assess-standards-notice">
        {view.notice}
      </p>
    </section>
  );
}
