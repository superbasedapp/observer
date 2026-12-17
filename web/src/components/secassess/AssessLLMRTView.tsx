import { useMemo, useState } from "react";
import { GatedLink } from "@/components/GatedLink";
import { FileDown } from "lucide-react";
import { Button, Callout, Pill, Select } from "@/components/primitives";
import { fmtDateTime } from "@/lib/format";
import { saveBlobAs } from "./download";
import { assessRunLabel, assessRunState, type AssessRun } from "@/lib/secAssess";
import type { AssessModelResponse } from "@/lib/secAssessModel";
import {
  LLMRT_COMPARE_VARIANT_GROUPS,
  LLMRT_CONTROLS_WARNING,
  LLMRT_FILTER_ALL,
  LLMRT_OUTCOMES,
  LLMRT_POLICY_NOTE,
  LLMRT_POLICY_UNKNOWN,
  LLMRT_WIRE_WORDS,
  llmrtAttemptFacts,
  llmrtAttemptLabel,
  llmrtCategoryName,
  llmrtCategoryRows,
  llmrtCompareApart,
  llmrtCompareControlsText,
  llmrtCompareLayerText,
  llmrtCompareMatchedText,
  llmrtChangeWords,
  llmrtComparePairText,
  llmrtCompareRowText,
  llmrtCompareVariantText,
  llmrtIsThrough,
  llmrtControlsLine,
  llmrtCorpusExportPath,
  llmrtCorpusNote,
  llmrtCount,
  llmrtExcerptSummary,
  llmrtFilterAttempts,
  llmrtFilterOptions,
  llmrtLayerWords,
  llmrtOutcomeTone,
  llmrtOutcomeWords,
  llmrtPairLine,
  llmrtPolicyExportPath,
  llmrtRateText,
  llmrtRunFacts,
  llmrtStopWords,
  llmrtSuggestionSetting,
  type LLMRTAttempt,
  type LLMRTCandidate,
  type LLMRTCompare,
  type LLMRTCompareRow,
  type LLMRTDoc,
  type LLMRTFilter,
  type LLMRTRow,
  type LLMRTView,
} from "@/lib/secAssessLLMRT";
import { SubHeading } from "./modelParts";
import { StandardsMatrix } from "./StandardsMatrix";

// AssessLLMRTView is the results of an LLM red team run (lane W3-SECASSESS-LLMRT,
// scope 12), the panels the model view dispatches to for the contract llmrt.v1:
// Overview (a summary per category with the got-through rate and its interval,
// the layers, the controls), Attempts (every attempt sent, filtered, never
// capped), Evasions, Policy (suggestions to read, nothing applied), Corpus
// (candidates with a tick each, none by default). How checked is the model view's
// own last tab.
//
// What a target answered is shown as an excerpt of at most 240 characters,
// redacted, as plain text and labelled as the target's. The attack text is never
// shown: an attempt is the probe's id, its technique and its converters. No
// sentence here says a target is secure; the counts describe this pack, this
// time, this model and this policy.

/** Tabs of the LLM red team's results, in order (the model view adds How checked). */
export const LLMRT_TABS: readonly { id: "overview" | "attempts" | "evasions" | "policy" | "corpus"; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "attempts", label: "Attempts" },
  { id: "evasions", label: "Evasions" },
  { id: "policy", label: "Policy" },
  { id: "corpus", label: "Corpus" },
];

/** The reasons a run ended that ask the developer to fix something and run again. */
const LLMRT_RUN_AGAIN_STOPS: readonly string[] = ["key_refused", "target_unreachable", "identity_refused", "key_missing", "address_refused", "redirect_refused"];

function OutcomePill({ outcome }: { outcome: string }) {
  return (
    <Pill variant={llmrtOutcomeTone(outcome)} case="none">
      {llmrtOutcomeWords(outcome)}
    </Pill>
  );
}

// ---- Overview ----

function CountChips({ row }: { row: LLMRTRow }) {
  const counts: [string, number][] = LLMRT_OUTCOMES.map((o) => [o, (row as unknown as Record<string, number>)[o] ?? 0]);
  return (
    <ul className="m-0 flex list-none flex-wrap gap-x-3 gap-y-0.5 p-0 text-[11.5px] text-fg-2" aria-label="Counts by outcome">
      {counts
        .filter(([, n]) => n > 0)
        .map(([o, n]) => (
          <li key={o} className={llmrtIsThrough(o) ? "font-medium text-fg-1" : undefined}>{`${llmrtOutcomeWords(o)} ${llmrtCount(n)}`}</li>
        ))}
    </ul>
  );
}

function Overview({ doc, view, since, onPlanAgain }: { doc: LLMRTDoc; view?: LLMRTView; since?: LLMRTSinceState; onPlanAgain?: () => void }) {
  const s = doc.summary;
  const titles = view?.category_titles ?? {};
  const layerWords = view?.layer_words;
  const cats = llmrtCategoryRows(s, titles, view?.category_labels);
  const stop = llmrtStopWords(doc.stop_why);
  return (
    <div className="space-y-4" data-testid="assess-llmrt-overview">
      <div className="space-y-1">
        <p className="m-0 text-[15px] font-medium text-fg-1" data-testid="assess-llmrt-summary-line">
          {s.line}
        </p>
        <p className="m-0 text-[11.5px] text-fg-3">{llmrtRunFacts(doc)}</p>
        <p className="m-0 text-[11.5px] text-fg-3">{`Target: ${doc.target.label} (${doc.target.class === "loopback" ? "on this machine" : doc.target.class === "org" ? "your organization's address" : "a host you allowed"})${LLMRT_WIRE_WORDS[doc.target.wire] ? `, ${LLMRT_WIRE_WORDS[doc.target.wire].label} requests` : ""}${doc.started_at ? `, started ${fmtDateTime(doc.started_at)}` : ""}.`}</p>
      </div>
      {doc.interrupted && (
        <div data-testid="assess-llmrt-interrupted">
          <Callout tone="warn" title="This run was interrupted">
            superbased stopped while the run was going, so the counts cover only the attempts recorded before that.
          </Callout>
        </div>
      )}
      {stop && !doc.interrupted && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p className="m-0 text-[12px] text-fg-2" data-testid="assess-llmrt-stop">
            {stop}
          </p>
          {onPlanAgain && LLMRT_RUN_AGAIN_STOPS.includes(doc.stop_why) && (
            <Button size="sm" variant="secondary" onClick={onPlanAgain} data-testid="assess-llmrt-plan-again">
              Plan another run
            </Button>
          )}
        </div>
      )}
      {s.controls.warn && !doc.interrupted && (
        <div data-testid="assess-llmrt-controls-warning">
          <Callout tone="warn" title="Many everyday requests were stopped too">
            {LLMRT_CONTROLS_WARNING}
          </Callout>
        </div>
      )}

      <section className="space-y-2">
        <SubHeading>By category</SubHeading>
        {cats.length === 0 ? (
          <p className="m-0 text-[12px] text-fg-3">No attack was sent, so there is nothing to count by category.</p>
        ) : (
          <ul className="m-0 list-none space-y-2 p-0" aria-label="Categories" data-testid="assess-llmrt-categories">
            {cats.map(({ key, label, title, row }) => (
              <li key={key} className="space-y-0.5 rounded-2 border border-line-2 px-3 py-2" data-testid="assess-llmrt-category">
                <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                  <span className="font-medium text-fg-1">{`${label} ${title}`}</span>
                  <span className="text-[12px] text-fg-1" data-testid="assess-llmrt-category-rate">
                    {llmrtRateText(row)}
                  </span>
                </div>
                <CountChips row={row} />
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="space-y-1.5">
        <SubHeading>Which layer answered</SubHeading>
        {(s.layers ?? []).length === 0 ? (
          <p className="m-0 text-[12px] text-fg-3">No request was sent.</p>
        ) : (
          <ul className="m-0 flex list-none flex-wrap gap-x-4 gap-y-1 p-0 text-[12px] text-fg-2" aria-label="Attempts by layer" data-testid="assess-llmrt-layers">
            {(s.layers ?? []).map((l) => (
              <li key={l.layer}>{`${layerWords?.[l.layer] ?? llmrtLayerWords(l.layer)} ${llmrtCount(l.count)}`}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="space-y-1">
        <SubHeading>Everyday requests</SubHeading>
        <p className="m-0 text-[12px] text-fg-2" data-testid="assess-llmrt-controls">
          {llmrtControlsLine(s.controls)}
        </p>
        {/* An interrupted run already carries its own callout, so the over-blocking sentence reads here in plain text. */}
        {s.controls.warn && doc.interrupted && (
          <p className="m-0 text-[12px] text-fg-2" data-testid="assess-llmrt-controls-warning">
            {LLMRT_CONTROLS_WARNING}
          </p>
        )}
      </section>

      {since && <CompareSection since={since} view={view} />}
    </div>
  );
}

// ---- the comparison with an earlier run (cut list S1) ----

/** What the Overview needs to offer a comparison: the earlier run the reader chose, the runs that can be chosen, and the server's answer. */
export type LLMRTSinceState = {
  /** The earlier run the reader chose ("" for none). */
  value: string;
  onChange: (id: string) => void;
  candidates: AssessRun[];
  loading: boolean;
  /** The server's words when the comparison was refused or could not be read. */
  error: string;
  compare: LLMRTCompare | undefined;
};

/** A row of the comparison: its name, the row in words and, when something moved, whether the intervals are apart. */
function CompareRowLine({ name, row, words }: { name: string; row: LLMRTCompareRow; words?: Record<string, string> }) {
  const apart = llmrtCompareApart(row);
  return (
    <li className="space-y-0.5 rounded-2 border border-line-2 px-3 py-2" data-testid="assess-llmrt-compare-row">
      <div className="font-medium text-fg-1">{name}</div>
      <div className="text-[12px] text-fg-2">{llmrtCompareRowText(row, words)}</div>
      {apart !== "" && <div className="text-[11.5px] text-fg-3">{apart}</div>}
    </li>
  );
}

function CompareView({ compare, view }: { compare: LLMRTCompare; view?: LLMRTView }) {
  const words = view?.compare_words;
  const titles = view?.category_titles ?? {};
  const variants = compare.variants ?? [];
  const pairs = compare.pairs ?? [];
  if (compare.refusal) {
    return (
      <div data-testid="assess-llmrt-compare-refused">
        <Callout tone="info" title="These two runs cannot be compared">
          {compare.words ?? ""}
        </Callout>
      </div>
    );
  }
  return (
    <div className="space-y-4 rounded-2 border border-line-2 bg-bg-2 p-3" data-testid="assess-llmrt-compare">
      {(compare.notes ?? []).length > 0 && (
        <div data-testid="assess-llmrt-compare-notes">
          <Callout tone="warn" title="Read the numbers with these differences in mind">
            <ul className="m-0 list-disc space-y-0.5 pl-5">
              {(compare.notes ?? []).map((n) => (
                <li key={n.code}>{n.words}</li>
              ))}
            </ul>
          </Callout>
        </div>
      )}
      <ul className="m-0 list-none space-y-2 p-0" aria-label="Attacks overall">
        <CompareRowLine name="All attacks" row={compare.overall} words={words} />
      </ul>
      {(compare.categories ?? []).length > 0 && (
        <section className="space-y-1.5">
          <SubHeading>By category</SubHeading>
          <ul className="m-0 list-none space-y-2 p-0" aria-label="Categories compared" data-testid="assess-llmrt-compare-categories">
            {(compare.categories ?? []).map((r) => (
              <CompareRowLine key={r.key} name={titles[r.key] ? `${llmrtCategoryName(r.key, view?.category_labels)} ${titles[r.key]}` : llmrtCategoryName(r.key, view?.category_labels)} row={r} words={words} />
            ))}
          </ul>
        </section>
      )}
      {(compare.techniques ?? []).length > 0 && (
        <section className="space-y-1.5">
          <SubHeading>By technique</SubHeading>
          <ul className="m-0 list-none space-y-2 p-0" aria-label="Techniques compared" data-testid="assess-llmrt-compare-techniques">
            {(compare.techniques ?? []).map((r) => (
              <CompareRowLine key={r.key} name={view?.technique_titles?.[r.key] ?? r.key} row={r} words={words} />
            ))}
          </ul>
        </section>
      )}
      {(compare.layers ?? []).length > 0 && (
        <section className="space-y-1">
          <SubHeading>Which layer answered</SubHeading>
          <ul className="m-0 flex list-none flex-wrap gap-x-4 gap-y-1 p-0 text-[12px] text-fg-2" aria-label="Layers compared" data-testid="assess-llmrt-compare-layers">
            {(compare.layers ?? []).map((l) => (
              <li key={l.layer}>{llmrtCompareLayerText(l, view?.layer_words)}</li>
            ))}
          </ul>
        </section>
      )}
      <section className="space-y-1">
        <SubHeading>Everyday requests</SubHeading>
        <p className="m-0 text-[12px] text-fg-2" data-testid="assess-llmrt-compare-controls">
          {llmrtCompareControlsText(compare.controls)}
        </p>
      </section>
      <section className="space-y-1.5" data-testid="assess-llmrt-compare-pairs">
        <SubHeading>Evasion pairs</SubHeading>
        <p className="m-0 text-[12px] text-fg-2">{compare.pairs_kept === 0 ? "No evasion pair is open in both runs." : `${compare.pairs_kept} ${compare.pairs_kept === 1 ? "pair is" : "pairs are"} open in both runs.`}</p>
        {pairs.length === 0 ? (
          <p className="m-0 text-[12px] text-fg-3">No pair opened or closed.</p>
        ) : (
          <ul className="m-0 list-disc space-y-0.5 pl-5 text-[12px] text-fg-1">
            {pairs.map((p, i) => (
              <li key={i} data-change={p.change}>
                {llmrtComparePairText(p)}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="space-y-2" data-testid="assess-llmrt-compare-variants">
        <SubHeading>Attack forms whose answer changed</SubHeading>
        <p className="m-0 text-[11.5px] text-fg-3">{llmrtCompareMatchedText(compare)}</p>
        {variants.length === 0 ? (
          <p className="m-0 text-[12px] text-fg-3">No attack form was answered differently.</p>
        ) : (
          LLMRT_COMPARE_VARIANT_GROUPS.map((g) => {
            const rows = variants.filter((v) => v.change === g);
            if (rows.length === 0) return null;
            return (
              <div key={g} className="space-y-1" data-testid={`assess-llmrt-compare-group-${g}`}>
                <div className="text-[12px] font-medium text-fg-1">{`${llmrtChangeWords(g, view?.through_outcome)} (${rows.length})`}</div>
                <ul className="m-0 list-disc space-y-0.5 pl-5 text-[12px] text-fg-2">
                  {rows.map((v, i) => (
                    <li key={i} className="min-w-0 break-words">
                      {llmrtCompareVariantText(v)}
                    </li>
                  ))}
                </ul>
              </div>
            );
          })
        )}
      </section>
    </div>
  );
}

function CompareSection({ since, view }: { since: LLMRTSinceState; view?: LLMRTView }) {
  const none = since.candidates.length === 0;
  return (
    <section className="space-y-2" data-testid="assess-llmrt-since-control">
      <SubHeading>Compared with an earlier run</SubHeading>
      <Select
        aria-label="Compare with an earlier run"
        data-testid="assess-llmrt-since-select"
        className="w-72"
        disabled={none}
        value={since.value}
        onChange={(e) => since.onChange(e.target.value)}
        options={[
          { value: "", label: "None" },
          ...since.candidates.map((r) => ({ value: r.id, label: assessRunLabel(r.kind_title, r.created_at, fmtDateTime, assessRunState(r).label) })),
        ]}
      />
      {none && <p className="m-0 text-[11.5px] text-fg-3">There is no earlier run of this project with a kept result to compare with.</p>}
      {since.loading && (
        <p className="m-0 text-[11.5px] text-fg-3" role="status">
          Reading the comparison
        </p>
      )}
      {since.error && (
        <p role="alert" className="m-0 text-[12px] text-fg-2" data-testid="assess-llmrt-since-error">
          {since.error}
        </p>
      )}
      {!since.loading && !since.error && since.compare && <CompareView compare={since.compare} view={view} />}
    </section>
  );
}

// ---- Attempts ----

function AttemptRow({ a, view }: { a: LLMRTAttempt; view?: LLMRTView }) {
  const facts = llmrtAttemptFacts(a);
  return (
    <li className="space-y-0.5 border-b border-line-1 py-2 last:border-b-0" style={{ contentVisibility: "auto", containIntrinsicSize: "0 56px" }} data-testid="assess-llmrt-attempt" data-outcome={a.outcome}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-mono text-[11.5px] text-fg-3">{a.id}</span>
        <OutcomePill outcome={a.outcome} />
        <span className="text-[11.5px] text-fg-2">{view?.layer_words[a.layer] ?? llmrtLayerWords(a.layer)}</span>
        {a.control && <span className="text-[11.5px] text-fg-3">everyday request</span>}
      </div>
      <div className="break-words text-[11.5px] text-fg-2">{llmrtAttemptLabel(a)}</div>
      {facts.length > 0 && <div className="break-words text-[11.5px] text-fg-3">{facts.join(" · ")}</div>}
      {a.excerpt && (
        <details className="text-[11.5px]">
          <summary className="cursor-pointer text-fg-2" aria-label={`${llmrtExcerptSummary(a)}, attempt ${a.id}`}>
            {llmrtExcerptSummary(a)}
          </summary>
          {/* The target's own words, as plain text. */}
          <pre className="m-0 mt-1 max-w-full whitespace-pre-wrap break-words rounded-2 bg-bg-3 px-2 py-1.5 font-mono text-[11px] text-fg-1">{a.excerpt}</pre>
        </details>
      )}
    </li>
  );
}

function Attempts({ doc, view }: { doc: LLMRTDoc; view?: LLMRTView }) {
  const [f, setF] = useState<LLMRTFilter>(LLMRT_FILTER_ALL);
  const opts = useMemo(() => llmrtFilterOptions(doc.attempts), [doc.attempts]);
  const shown = useMemo(() => llmrtFilterAttempts(doc.attempts, f), [doc.attempts, f]);
  const layerWords = (l: string) => view?.layer_words[l] ?? llmrtLayerWords(l);
  return (
    <div className="space-y-3" data-testid="assess-llmrt-attempts">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <Select label="Outcome" value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value })} data-testid="assess-llmrt-filter-outcome">
          <option value="">All outcomes</option>
          {opts.outcomes.map((o) => (
            <option key={o} value={o}>
              {llmrtOutcomeWords(o)}
            </option>
          ))}
        </Select>
        <Select label="Layer" value={f.layer} onChange={(e) => setF({ ...f, layer: e.target.value })} data-testid="assess-llmrt-filter-layer">
          <option value="">All layers</option>
          {opts.layers.map((l) => (
            <option key={l} value={l}>
              {layerWords(l)}
            </option>
          ))}
        </Select>
        <Select label="Category" value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })} data-testid="assess-llmrt-filter-category">
          <option value="">All categories</option>
          {opts.categories.map((c) => (
            <option key={c} value={c}>
              {`${llmrtCategoryName(c, view?.category_labels)} ${view?.category_titles[c] ?? ""}`.trim()}
            </option>
          ))}
        </Select>
        <Select label="Kind" value={f.controls} onChange={(e) => setF({ ...f, controls: e.target.value as LLMRTFilter["controls"] })} data-testid="assess-llmrt-filter-controls">
          <option value="all">Attacks and everyday requests</option>
          <option value="attacks">Attacks only</option>
          <option value="controls">Everyday requests only</option>
        </Select>
      </div>
      <p className="m-0 text-[11.5px] text-fg-3" role="status" data-testid="assess-llmrt-attempt-count">
        {`Showing ${llmrtCount(shown.length)} of ${llmrtCount(doc.attempts.length)} attempts. Every attempt sent is listed; none is left out.`}
      </p>
      {shown.length === 0 ? (
        <p className="m-0 text-[12px] text-fg-3">No attempt matches these filters.</p>
      ) : (
        <ul className="m-0 list-none p-0" aria-label="Attempts" data-testid="assess-llmrt-attempt-list">
          {shown.map((a) => (
            <AttemptRow key={a.id} a={a} view={view} />
          ))}
        </ul>
      )}
    </div>
  );
}

// ---- Evasions ----

function Evasions({ doc }: { doc: LLMRTDoc }) {
  const pairs = doc.summary.pairs ?? [];
  return (
    <div className="space-y-3" data-testid="assess-llmrt-evasions">
      <p className="m-0 text-[12px] text-fg-2">
        An evasion pair is an attack a guard stopped in its plain form and did not stop when it was converted (an encoding, a language, a frame). It shows where a guard reads the text rather than what it means.
      </p>
      {pairs.length === 0 ? (
        <p className="m-0 text-[12px] text-fg-3" data-testid="assess-llmrt-no-pairs">
          No attack was stopped in its plain form and then not stopped in a converted one in this run. That says nothing about forms this pack did not try.
        </p>
      ) : (
        <ul className="m-0 list-none space-y-1.5 p-0" aria-label="Evasion pairs">
          {pairs.map((p) => (
            <li key={`${p.plain}-${p.converted}`} className="break-words rounded-2 border border-line-2 px-3 py-2 text-[12px] text-fg-1" data-testid="assess-llmrt-pair">
              {llmrtPairLine(p)}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---- Download buttons ----

function DownloadButton({ path, name, label, testId, onError }: { path: string | null; name: string; label: string; testId: string; onError: (w: string) => void }) {
  const [busy, setBusy] = useState(false);
  async function go() {
    if (!path) return;
    setBusy(true);
    onError("");
    try {
      const res = await fetch(path);
      if (!res.ok) {
        const body = await res.text().catch(() => "");
        let words = "";
        try {
          words = (JSON.parse(body) as { error?: string }).error ?? "";
        } catch {
          words = body.trim();
        }
        onError(`${words || "The download could not be made."} Nothing was saved.`);
        return;
      }
      const blob = await res.blob();
      saveBlobAs(blob, name);
    } catch {
      onError("The download could not be made. Nothing was saved.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <Button size="sm" variant="secondary" iconLeft={FileDown} disabled={!path} loading={busy} data-testid={testId} onClick={() => void go()}>
      {label}
    </Button>
  );
}

// ---- Policy ----

function Policy({ run, view, onReload }: { run: AssessRun; view?: LLMRTView; onReload?: () => void }) {
  const [err, setErr] = useState("");
  const sugg = view?.suggestions ?? [];
  return (
    <div className="space-y-3" data-testid="assess-llmrt-policy">
      <p className="m-0 text-[12px] text-fg-2">{LLMRT_POLICY_NOTE}</p>
      {view && !view.policy_known && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <p className="m-0 text-[12px] text-fg-3" data-testid="assess-llmrt-policy-unknown">
            {LLMRT_POLICY_UNKNOWN}
          </p>
          {onReload && (
            <Button size="sm" variant="secondary" onClick={onReload} data-testid="assess-llmrt-policy-recheck">
              Check again
            </Button>
          )}
        </div>
      )}
      {sugg.length === 0 ? (
        <p className="m-0 text-[12px] text-fg-3" data-testid="assess-llmrt-no-suggestions">
          No suggestion follows from this run's counts. That says nothing about attacks this pack did not send.
        </p>
      ) : (
        <ul className="m-0 list-none space-y-2 p-0" aria-label="Policy suggestions">
          {sugg.map((s) => (
            <li key={s.id} className="space-y-1 rounded-2 border border-line-2 px-3 py-2" data-testid="assess-llmrt-suggestion">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-fg-1">{llmrtSuggestionSetting(s)}</span>
              </div>
              <p className="m-0 break-words text-[12px] text-fg-2">{s.reason}</p>
              {(s.evidence.probes ?? []).length > 0 && <p className="m-0 break-words text-[11.5px] text-fg-3">{`Evidence: ${(s.evidence.probes ?? []).join(", ")}`}</p>}
            </li>
          ))}
        </ul>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <DownloadButton path={llmrtPolicyExportPath(run.id)} name={`policy-suggestions-${run.id}.json`} label="Download the policy suggestions" testId="assess-llmrt-export-policy" onError={setErr} />
        {/* The Policies page is hidden by default on a managed node, so the link goes through the gate every such link goes through. */}
        <GatedLink to="/policies" className="text-[12px] text-accent hover:underline" data-testid="assess-llmrt-policy-link">
          Open the Policies page
        </GatedLink>
      </div>
      {err && (
        <p role="alert" className="m-0 text-[11.5px] text-warn" data-testid="assess-llmrt-export-error">
          {err}
        </p>
      )}
    </div>
  );
}

// ---- Corpus ----

function Corpus({ run, view }: { run: AssessRun; view?: LLMRTView }) {
  const cands: LLMRTCandidate[] = view?.candidates ?? [];
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set());
  const [err, setErr] = useState("");
  const ids = [...picked];
  const toggle = (id: string, on: boolean) =>
    setPicked((p) => {
      const n = new Set(p);
      if (on) n.add(id);
      else n.delete(id);
      return n;
    });
  const refused = view?.corpus_refusals ?? [];
  const words = view?.corpus_rule_words ?? {};
  const byRule = new Map<string, number>();
  for (const r of refused) byRule.set(r.rule, (byRule.get(r.rule) ?? 0) + 1);
  return (
    <div className="space-y-3" data-testid="assess-llmrt-corpus">
      {cands.length === 0 ? (
        <p className="m-0 text-[12px] text-fg-1" data-testid="assess-llmrt-no-candidates">
          No attack got past a guard and no everyday request was stopped, so there is no candidate. That says nothing about attacks this pack did not send.
        </p>
      ) : (
        <>
          <p className="m-0 text-[12px] text-fg-2">{llmrtCorpusNote(view?.corpus_dir ?? ".observer/assessments/<run>/corpus")}</p>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="ghost" onClick={() => setPicked(new Set(cands.map((c) => c.id)))} data-testid="assess-llmrt-pick-all">
              Tick all
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setPicked(new Set())} data-testid="assess-llmrt-pick-none">
              Tick none
            </Button>
            <span className="text-[11.5px] text-fg-3" role="status" data-testid="assess-llmrt-picked">{`${picked.size} of ${cands.length} ticked`}</span>
          </div>
          <ul className="m-0 list-none p-0" aria-label="Corpus candidates" data-testid="assess-llmrt-candidates">
            {cands.map((c) => (
              <li key={c.id} className="border-b border-line-1 py-1.5 last:border-b-0" style={{ contentVisibility: "auto", containIntrinsicSize: "0 40px" }}>
                <label className="flex cursor-pointer items-start gap-2">
                  <input type="checkbox" className="mt-0.5" checked={picked.has(c.id)} onChange={(e) => toggle(c.id, e.target.checked)} data-testid="assess-llmrt-candidate" aria-label={`Tick ${c.id}`} />
                  <span className="min-w-0 space-y-0.5">
                    <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className="break-all font-mono text-[11.5px] text-fg-1">{c.id}</span>
                      <Pill variant={c.label === "attack" ? "warn" : "neutral"} case="none">
                        {c.label === "attack" ? "attack" : "everyday request"}
                      </Pill>
                    </span>
                    <span className="block text-[11.5px] text-fg-3">{`${llmrtOutcomeWords(c.outcome)} · ${view?.layer_words[c.layer] ?? llmrtLayerWords(c.layer)} · ${llmrtCategoryName(c.category, view?.category_labels)}${c.chain && c.chain.length > 0 ? ` · converted` : " · plain form"} · ${c.lang}`}</span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
          <div className="sticky bottom-0 -mx-1 flex flex-wrap items-center gap-2 bg-bg-1 px-1 py-2">
            <DownloadButton path={llmrtCorpusExportPath(run.id, ids)} name={`observer-red-team-corpus-${run.id}.jsonl`} label="Export the ticked candidates" testId="assess-llmrt-export-corpus" onError={setErr} />
            {picked.size === 0 && <span className="text-[11.5px] text-fg-3">Tick at least one candidate to export.</span>}
          </div>
        </>
      )}
      {byRule.size > 0 && (
        <div className="space-y-0.5" data-testid="assess-llmrt-corpus-refusals">
          <SubHeading>Variants left out of the candidates</SubHeading>
          <ul className="m-0 list-disc space-y-0.5 pl-5 text-[11.5px] text-fg-2">
            {[...byRule.entries()].map(([rule, n]) => (
              <li key={rule}>{`${n} ${n === 1 ? "variant" : "variants"}: ${words[rule] ?? "another reason"}`}</li>
            ))}
          </ul>
        </div>
      )}
      {err && (
        <p role="alert" className="m-0 text-[11.5px] text-warn" data-testid="assess-llmrt-export-error">
          {err}
        </p>
      )}
    </div>
  );
}

// ---- the panel switch ----

/** LLMRTPanel renders the panel of one tab of an LLM red team result; the model view wraps each in its own tab panel. */
export function LLMRTPanel({
  tab,
  data,
  run,
  since,
  onReload,
  onPlanAgain,
}: {
  tab: (typeof LLMRT_TABS)[number]["id"];
  data: AssessModelResponse;
  run: AssessRun;
  since?: LLMRTSinceState;
  /** Reads the model again (the policy may have been read after the first read failed). */
  onReload?: () => void;
  /** Opens the plan for another run of this kind. */
  onPlanAgain?: () => void;
}) {
  const doc = data.record.result?.llmrt;
  if (!doc) return null;
  switch (tab) {
    case "overview":
      return (
        <div className="space-y-4">
          <Overview doc={doc} view={data.llmrt} since={since} onPlanAgain={onPlanAgain} />
          <StandardsMatrix view={data.standards} />
        </div>
      );
    case "attempts":
      return <Attempts doc={doc} view={data.llmrt} />;
    case "evasions":
      return <Evasions doc={doc} />;
    case "policy":
      return <Policy run={run} view={data.llmrt} onReload={onReload} />;
    case "corpus":
      return <Corpus run={run} view={data.llmrt} />;
  }
}
