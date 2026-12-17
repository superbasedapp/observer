import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Button, Callout, InfoDisclosure, Modal, Pill, Skeleton, TabPanel, TabStrip, type TabDef } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { useApi } from "@/lib/useApi";
import { ApiError, apiReason } from "@/lib/api";
import { fmtDateTime, fmtRelative } from "@/lib/format";
import { ASSESS_REFUSALS, assessAuditLine, assessRefusalWords, assessSubAgentsRunLine, type AssessRun } from "@/lib/secAssess";
import {
  assessModelPath,
  bandCounts,
  bandTone,
  defaultSince,
  itemCounts,
  limitsSummary,
  modelOpenable,
  modelSubtitle,
  modelTitle,
  owaspLLMAttribution,
  partialNotice,
  plural,
  redactionNote,
  sinceCandidates,
  usesOwaspLLM,
  type AssessModelResponse,
  type ModelRecord,
} from "@/lib/secAssessModel";
import { makerOf, type Maker } from "@/lib/secAssessMaker";
import { FIX_AFTER_END_WORDS, assessFixEnabled } from "@/lib/secAssessFix";
import { retestCandidates, retestsByFinding, type RetestRequest } from "@/lib/secAssessRetest";
import { closesByFinding, replayAnyRunning, replaysByFinding } from "@/lib/secAssessReplay";
import { LLMRT_AGENT_KIND } from "@/lib/secAssessLLMRTAgent";
import { AssessExercise } from "./AssessExercise";
import { LLMRTPanel, LLMRT_TABS } from "./AssessLLMRTView";
import { AssessRetestContext, RetestClosedNote, type AssessRetestContextValue } from "./AssessRetestLabel";
import { RetestAction } from "./AssessRetestPicker";
import { RetestReplayed, RetestResults } from "./AssessRetestView";
import { AssessFixContext } from "./AssessFixButton";
import { AssessRecordingContext, RecordingBlock } from "./AssessRecording";
import { AssessReplayContext, type AssessReplayContextValue } from "./AssessReplay";
import { CoverageMatrix } from "./CoverageMatrix";
import { ElementMatrix } from "./ElementMatrix";
import { ExportMenu } from "./ExportMenu";
import { FindingList } from "./FindingEvidence";
import { StandardsMatrix } from "./StandardsMatrix";
import { FlowTable } from "./FlowTable";
import { LimitsStrip } from "./LimitsStrip";
import { ModelHeader, ModelOverview } from "./ModelOverview";
import { SystemView } from "./SystemView";
import { ThreatTable } from "./ThreatTable";
import { TreeList } from "./TreeList";
import { AgentText, MakerProvider, SubHeading, useMaker, useMakerWords } from "./modelParts";
import { AssessRunAgain } from "./AssessRunAgain";

// AssessModelView is the model view of one assessment run
// (docs/plans/security-assessments-depth-plan-2026-11-14.md, wave 6): the
// checked copy of the agent's model, the way Observer built it, in tabs. A
// threat model has Overview, Threats, Matrix, System, Flows, Attack trees and
// How checked; a penetration test has Coverage first, then Findings and How
// checked. A tab with nothing in it stays, with an
// honest empty state.
//
// What the agent wrote is shown as text and labelled as the agent's. What
// Observer computed (the band, the state of each cited place, the matrix
// cells, the coverage reading) is Observer's. Nothing here says a model is
// right: see the limits on the last tab.

/** The tab ids of both kinds of model view. */
export type ModelTabId = "overview" | "threats" | "matrix" | "system" | "flows" | "trees" | "coverage" | "findings" | "exercise" | "results" | "replayed" | "attempts" | "evasions" | "policy" | "corpus" | "checked";

type Kind = "tm" | "pt" | "rt" | "llm" | "none";

function kindOf(contract: string): Kind {
  if (contract === "threatmodel.v1") return "tm";
  if (contract === "pentest.v1") return "pt";
  if (contract === "retest.v1") return "rt";
  if (contract === "llmrt.v1") return "llm";
  return "none";
}

/** The sentence for a run whose checked copy is not stored. */
export const NO_STORED_MODEL_WORDS =
  "No checked copy of this model is stored (it was deleted, or the run was never checked). Validate the run again.";

/** modelErrorWords is what a refused or failed read of the model says, in words: a missing checked copy, the server's own sentence for a 409, else the error's reason. */
export function modelErrorWords(e: unknown): string {
  if (e instanceof ApiError && e.status === 404) {
    return e.body.trim() === "unknown run" ? "This run is no longer listed." : NO_STORED_MODEL_WORDS;
  }
  return assessRefusalWords(e) ?? apiReason(e);
}

/** modelTabs lists the tabs of a record, in order. Every tab of a kind is listed whether or not it has anything to show; a record with no model keeps only How checked. */
export function modelTabs(rec: ModelRecord): TabDef<ModelTabId>[] {
  const kind = kindOf(rec.contract);
  const tm = rec.result?.tm;
  const pt = rec.result?.pt;
  const checked: TabDef<ModelTabId> = { id: "checked", label: "How checked" };
  if (kind === "tm" && tm) {
    const flows = tm.system?.flows?.length ?? 0;
    const trees = tm.attack_trees?.length ?? 0;
    return [
      { id: "overview", label: "Overview" },
      { id: "threats", label: "Threats", ariaLabel: "Threats", count: tm.threats?.length ?? 0 },
      { id: "matrix", label: "Matrix" },
      { id: "system", label: "System" },
      { id: "flows", label: "Flows", ariaLabel: "Flows", count: flows },
      { id: "trees", label: "Attack trees", ariaLabel: "Attack trees", count: trees },
      checked,
    ];
  }
  if (kind === "pt" && pt) {
    return [
      // A red team's account of its exercise comes first: it is what the run was for.
      ...(pt.exercise ? [{ id: "exercise" as const, label: "Exercise" }] : []),
      { id: "coverage", label: "Coverage" },
      { id: "findings", label: "Findings", ariaLabel: "Findings", count: pt.findings?.length ?? 0 },
      checked,
    ];
  }
  if (kind === "llm" && rec.result?.llmrt) {
    return [...LLMRT_TABS.map((t) => (t.id === "attempts" ? { ...t, ariaLabel: "Attempts", count: rec.result?.llmrt?.attempts?.length ?? 0 } : t)), checked];
  }
  if (kind === "rt" && rec.result?.rt) {
    return [{ id: "results", label: "Results", ariaLabel: "Results", count: rec.result.rt.results?.length ?? 0 }, { id: "replayed", label: "Replayed" }, checked];
  }
  return [checked];
}

const TAB_PREFIX = "assess-model";

/** Notices over the tabs: the check is out of date, cited files changed, only the report is kept, the check was partial, secrets are hidden. */
function Notices({ data, onShowChecked }: { data: AssessModelResponse; onShowChecked: () => void }) {
  const drift = data.drift ?? [];
  const maker = useMaker();
  const words = useMakerWords();
  const note = redactionNote(data.redaction, data.record?.contract, maker);
  const partial = partialNotice(data.record);
  return (
    <div className="space-y-2">
      {data.stale && (
        <div data-testid="assess-model-stale">
          <Callout tone="warn" title={words.staleTitle}>
            What is shown is the checked copy, which may not match the file now. Check the run again to read the new one.
          </Callout>
        </div>
      )}
      {partial && (
        <div data-testid="assess-model-partial">
          <Callout
            tone="info"
            title={partial.title}
            action={
              <Button size="sm" variant="ghost" onClick={onShowChecked}>
                How checked
              </Button>
            }
          >
            {partial.text}
          </Callout>
        </div>
      )}
      {drift.length > 0 && (
        <div data-testid="assess-model-drift">
          <Callout tone="info" title="Some cited files read differently now">
            {`${drift.length} project ${plural(drift.length, "file reads", "files read")} differently from when the references were checked, so the words about those places may be out of date.`}
            <InfoDisclosure summary="Which files" className="mt-1.5">
              <ul className="m-0 list-none space-y-0.5 p-0">
                {drift.map((f, i) => (
                  <li key={i}>
                    <code className="break-all font-mono text-[11px]">{f}</code>
                  </li>
                ))}
              </ul>
            </InfoDisclosure>
          </Callout>
        </div>
      )}
      {data.record.truncated && (
        <div data-testid="assess-model-truncated">
          <Callout tone="info" title="Only the report is kept">
            The model did not fit the stored copy, so there is no model to show here. What the check found is under How checked.
          </Callout>
        </div>
      )}
      {note && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-model-redaction">
          {note}
        </p>
      )}
    </div>
  );
}

/** LimitsSummary is kept above the tabs whatever tab is open: what this view does not tell you, in a line or two, with a way to the full list on the last tab. */
function LimitsSummary({ contract, kind, onMore }: { contract: string; kind?: string; onMore: () => void }) {
  const lines = limitsSummary(contract, kind, useMaker());
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1 rounded-2 border border-line-2 bg-bg-2 px-3 py-2" data-testid="assess-model-limits-summary">
      <div className="min-w-0 flex-1 space-y-0.5">
        <SubHeading>What this does not tell you</SubHeading>
        {lines.map((l, i) => (
          <p key={i} className="m-0 text-[11.5px] text-fg-2">
            {l}
          </p>
        ))}
      </div>
      <Button size="sm" variant="ghost" onClick={onMore}>
        All the limits
      </Button>
    </div>
  );
}

function PentestNotes({ summary, limits }: { summary?: string; limits?: string[] }) {
  const words = useMakerWords();
  const own = (limits ?? []).filter((s) => typeof s === "string" && s !== "");
  return (
    <div className="space-y-3">
      <div className="space-y-1">
        <SubHeading>{words.summaryHeading}</SubHeading>
        {summary ? <AgentText>{summary}</AgentText> : <p className="m-0 text-[11.5px] text-fg-3">{words.noSummary}</p>}
      </div>
      {own.length > 0 && (
        <div className="space-y-1">
          <SubHeading>{words.limitsHeading}</SubHeading>
          <ul className="m-0 list-disc space-y-0.5 pl-5 text-[12px] text-fg-1">
            {own.map((s, i) => (
              <li key={i} className="min-w-0 whitespace-pre-wrap break-words">
                {s}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function AssessModelView({
  run,
  runs,
  onClose,
  initialTab,
  initialSince,
  initialItem,
  onRetest,
  onOpenRun,
  onPlanAgain,
  onRunAgain,
}: {
  run: AssessRun;
  /** Every run of the list: the earlier runs a threat model can be compared with come from it. */
  runs: AssessRun[];
  onClose: () => void;
  /** The tab to open first (a deep link, and tests). */
  initialTab?: ModelTabId;
  /** An earlier run to compare with at first. */
  initialSince?: string;
  /** The id of the finding to open at first, on the Findings tab (the Findings list's link to the run that found it). */
  initialItem?: string;
  /** Opens the retest's plan with the findings the picker chose. Absent: this view offers no retest. */
  onRetest?: (req: RetestRequest) => void;
  /** Opens another run's own view (a retest that labelled a finding of this run). */
  onOpenRun?: (runId: string) => void;
  /** Opens the plan for another run of a kind (the LLM red team's stop that asks for a fix and a new run). */
  onPlanAgain?: (kindId: string) => void;
  /** Opens the plan of a run Observer made itself with the same inputs filled in. Absent: this view offers no run again. */
  onRunAgain?: (run: AssessRun) => void;
}) {
  // The comparison opens on the earlier run the run was launched with, when that run can still be compared with; a caller that names one (a deep link, a test) wins, and "" means none.
  const [since, setSince] = useState(() => initialSince ?? defaultSince(run, sinceCandidates(run, runs)));
  const [tab, setTab] = useState<ModelTabId | null>(initialTab ?? null);
  // The model is read once; the comparison is a second read that adds only its `since` member, so a comparison the server refuses leaves the model on screen.
  const base = useApi<AssessModelResponse>(assessModelPath(run.id), undefined, [run.id]);
  const cmp = useApi<AssessModelResponse>(since ? assessModelPath(run.id, since) : null, undefined, [run.id, since]);
  const data = base.data;
  const rec = data?.record;
  const kind = rec ? kindOf(rec.contract) : "none";
  // Who made the run is ONE closed value the server sends; every sentence about who did the work is chosen by it.
  const maker: Maker = makerOf(data?.maker, rec?.contract);
  const tabs = useMemo(() => (rec ? modelTabs(rec) : []), [rec]);
  // A link to one finding opens the tab that lists it.
  const wanted: ModelTabId | null = tab ?? (initialItem ? (kind === "pt" ? "findings" : kind === "tm" ? "threats" : null) : null);
  const active: ModelTabId = wanted !== null && tabs.some((t) => t.id === wanted) ? wanted : (tabs[0]?.id ?? "checked");
  const tm = rec?.result?.tm;
  const pt = rec?.result?.pt;
  const rt = rec?.result?.rt;
  const llm = rec?.result?.llmrt;
  const report = rec?.result?.report;
  const hasModel = kind === "tm" ? !!tm : kind === "pt" ? !!pt : kind === "rt" ? !!rt : kind === "llm" ? !!llm : false;
  // A fix may be asked for from a stored model once its run has ended: until then the server refuses (a fix would change the files the run's git check is watching), so the button is not offered and a line says why.
  const fixCtx = useMemo(() => ({ runId: run.id, enabled: assessFixEnabled(hasModel, run.ended_at) }), [run.id, hasModel, run.ended_at]);
  // The labels the run's retests gave its findings, and whether a retest's own view can be opened from here.
  const closedNoteId = useId();
  const retestCtx = useMemo<AssessRetestContextValue>(
    () => ({
      byFinding: retestsByFinding(data?.retests),
      noteId: closedNoteId,
      canOpen: (id) => !!onOpenRun && runs.some((r) => r.id === id && modelOpenable(r)),
      open: onOpenRun,
      // The same condition the Retest block over the findings uses to show its button.
      retestOffered: kind === "pt" && maker !== "observer" && !!onRetest && report?.state !== "invalid" && run.kind !== LLMRT_AGENT_KIND && run.project_gone !== true && retestCandidates(pt).length > 0,
    }),
    [data?.retests, onOpenRun, runs, closedNoteId, kind, maker, onRetest, report?.state, run.kind, run.project_gone, pt],
  );
  // Some finding carries a retest label: the one sentence that nothing was closed is printed over the findings, and each labelled row's tag points at it (N-13).
  const labelled = retestCtx.byFinding.size > 0;
  // The replays of the run's findings in a fresh box (lane A2) and whether another can be asked for. While one runs the answer is read again every few seconds, so the finding shows its record as soon as it is closed.
  const reloadRef = useRef(base.reload);
  reloadRef.current = base.reload;
  const replayRunning = replayAnyRunning(data?.replays, data?.replay_state);
  const replayCtx = useMemo<AssessReplayContextValue>(
    () => ({
      runId: run.id,
      // A run Observer made itself has no replay state: it closes from a newer test, and the server's close answers say so.
      enabled: kind === "pt" && hasModel && (maker === "observer" ? !!data?.closes : !!data?.replay_state),
      byFinding: replaysByFinding(data?.replays),
      state: data?.replay_state,
      closes: closesByFinding(data?.closes),
      anyRunning: replayRunning,
      maker,
      onRunAgain: maker === "observer" && onRunAgain ? () => onRunAgain(run) : undefined,
      reload: () => reloadRef.current(),
    }),
    [run, kind, hasModel, maker, onRunAgain, data?.replays, data?.replay_state, data?.closes, replayRunning],
  );
  useEffect(() => {
    if (!replayRunning) return;
    const t = window.setInterval(() => reloadRef.current(), 2500);
    return () => window.clearInterval(t);
  }, [replayRunning]);

  const candidates = useMemo(() => sinceCandidates(run, runs), [run, runs]);
  const cmpDiff = cmp.data?.since && (!cmp.data.since.prev_run || cmp.data.since.prev_run === since) ? cmp.data.since : undefined;
  // The LLM red team's comparison arrives in its own member of the same answer.
  const cmpCompare = cmp.data?.llmrt?.compare && (!cmp.data.llmrt.compare.prev_run || cmp.data.llmrt.compare.prev_run === since) ? cmp.data.llmrt.compare : undefined;
  const cmpHave = kind === "llm" ? cmpCompare : cmpDiff;
  const cmpFetching = cmp.loading || cmp.isStale || (cmp.isRefreshing && !cmpHave);
  const sinceCommon = {
    value: since,
    onChange: setSince,
    candidates,
    // A comparison already on screen stays while it is read again; a refusal or a failed read shows only when there is none.
    loading: since !== "" && !cmpHave && !cmp.error && cmpFetching,
    error:
      since === "" || cmpHave
        ? ""
        : cmp.error
          ? modelErrorWords(cmp.error)
          : !cmpFetching
            ? "The comparison is not available for that run."
            : "",
  };
  const sinceState = { ...sinceCommon, diff: since !== "" ? cmpDiff : undefined };
  const llmrtSince = { ...sinceCommon, compare: since !== "" ? cmpCompare : undefined };

  const validatedAt = rec?.validated_at ?? run.validation?.at;
  const audit = assessAuditLine(run);
  const subtitle = modelSubtitle(run.created_at, validatedAt, fmtDateTime, fmtRelative);
  const showChecked = () => setTab("checked");

  return (
    <Modal
      open
      onClose={onClose}
      title={<TitleWithHelp text={modelTitle(run)} helpId="card.code_security_assess_model" />}
      subtitle={subtitle || undefined}
      width={1240}
      bodyClassName="px-5 py-4"
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-2">
          {kind === "rt" ? (
            <p className="m-0 min-w-0 flex-1 basis-64 text-[11.5px] text-fg-3" data-testid="assess-retest-no-export">
              {ASSESS_REFUSALS.retest_no_export.words}
            </p>
          ) : (
            <ExportMenu data={data} run={run} />
          )}
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
        </div>
      }
    >
      <MakerProvider value={maker}>
      <AssessFixContext.Provider value={fixCtx}>
      <AssessRetestContext.Provider value={retestCtx}>
      <AssessReplayContext.Provider value={replayCtx}>
      <AssessRecordingContext.Provider value={data?.recording}>
      <div className="min-w-0 space-y-3" data-testid="assess-model">
        {!data && base.loading && (
          <div className="space-y-2" role="status" aria-label="Loading the model">
            <p className="m-0 text-[12.5px] text-fg-3">Loading the model</p>
            <Skeleton className="h-24 w-full" />
          </div>
        )}
        {!data && base.error && (
          <div className="space-y-2">
            <p role="alert" className="m-0 text-[12.5px] text-fg-2" data-testid="assess-model-error">
              {modelErrorWords(base.error)}
            </p>
            <Button size="sm" variant="secondary" onClick={base.reload}>
              Read again
            </Button>
          </div>
        )}
        {data && rec && (
          <>
            <Notices data={data} onShowChecked={showChecked} />
            <LimitsSummary contract={rec.contract} kind={run.kind} onMore={showChecked} />
            {hasModel && !fixCtx.enabled && (active === "threats" || active === "findings") && (
              <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-fix-after-end">
                {FIX_AFTER_END_WORDS}
              </p>
            )}
            {!hasModel && !rec.truncated && (
              <div data-testid="assess-model-none">
                <Callout tone="info" title="No model was kept">
                  The file was refused or could not be kept, so there is no model to show. What the check found is under How checked.
                </Callout>
              </div>
            )}
            <TabStrip tabs={tabs} value={active} onChange={setTab} idPrefix={TAB_PREFIX} ariaLabel="Model sections" />

            {kind === "tm" && tm && report && (
              <>
                <TabPanel id="overview" active={active} idPrefix={TAB_PREFIX}>
                  <ModelOverview data={data} doc={tm} since={sinceState} />
                </TabPanel>
                <TabPanel id="threats" active={active} idPrefix={TAB_PREFIX}>
                  <ThreatTable doc={tm} vocab={data.vocab} counts={itemCounts(rec, "threats")} />
                </TabPanel>
                <TabPanel id="matrix" active={active} idPrefix={TAB_PREFIX}>
                  <ElementMatrix doc={tm} cov={report.tm} vocab={data.vocab} />
                </TabPanel>
                <TabPanel id="system" active={active} idPrefix={TAB_PREFIX}>
                  <SystemView doc={tm} vocab={data.vocab} />
                </TabPanel>
                <TabPanel id="flows" active={active} idPrefix={TAB_PREFIX}>
                  <FlowTable doc={tm} mermaid={data.mermaid} />
                </TabPanel>
                <TabPanel id="trees" active={active} idPrefix={TAB_PREFIX}>
                  <TreeList trees={tm.attack_trees} />
                </TabPanel>
              </>
            )}

            {kind === "pt" && pt && report && (
              <>
                <TabPanel id="coverage" active={active} idPrefix={TAB_PREFIX}>
                  <div className="space-y-4">
                    <ModelHeader data={data} />
                    <CoverageMatrix pt={report.pt} claims={pt.coverage} doc={pt} vocab={data.vocab} showCounts={!data.coverage_line} />
                    <StandardsMatrix view={data.standards} />
                    <PentestNotes summary={pt.summary} limits={pt.limits} />
                  </div>
                </TabPanel>
                <TabPanel id="exercise" active={active} idPrefix={TAB_PREFIX}>
                  {pt.exercise && <AssessExercise pt={pt} />}
                </TabPanel>
                <TabPanel id="findings" active={active} idPrefix={TAB_PREFIX}>
                  <div className="space-y-3">
                    {maker === "observer" ? (
                      onRunAgain && <AssessRunAgain run={run} onRunAgain={onRunAgain} />
                    ) : onRetest && report.state !== "invalid" && run.kind !== LLMRT_AGENT_KIND ? (
                      <RetestAction run={run} doc={pt} vocab={data.vocab} onRetest={onRetest} closedNote={labelled ? <RetestClosedNote id={closedNoteId} /> : undefined} />
                    ) : (
                      labelled && <RetestClosedNote id={closedNoteId} />
                    )}
                    <div className="flex flex-wrap items-center gap-1.5" data-testid="assess-model-bands">
                      {[...bandCounts(pt.findings ?? [])].reverse().map((c) => (
                        <Pill key={c.band} variant={c.n > 0 ? bandTone(c.band) : "neutral"} case="none">
                          {`${c.band} ${c.n}`}
                        </Pill>
                      ))}
                    </div>
                    <RecordingBlock />
                    {data.sub_agents === true && (
                      <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-findings-subagents">
                        {assessSubAgentsRunLine(data)} Whether sub-agents make a test better has not been measured.
                      </p>
                    )}
                    <FindingList findings={pt.findings} vocab={data.vocab} counts={itemCounts(rec, "findings")} probes={data.probes} probeLog={data.probe_log} evidence={report.evidence} issues={report.issues} standards={data.standards} initialExpanded={initialItem} />
                  </div>
                </TabPanel>
              </>
            )}

            {kind === "llm" && llm && (
              <>
                {LLMRT_TABS.map((t) => (
                  <TabPanel key={t.id} id={t.id} active={active} idPrefix={TAB_PREFIX}>
                    <LLMRTPanel tab={t.id} data={data} run={run} since={llmrtSince} onReload={base.reload} onPlanAgain={onPlanAgain ? () => onPlanAgain(run.kind) : undefined} />
                  </TabPanel>
                ))}
              </>
            )}

            {kind === "rt" && rt && report && (
              <>
                <TabPanel id="results" active={active} idPrefix={TAB_PREFIX}>
                  <RetestResults data={data} run={run} />
                </TabPanel>
                <TabPanel id="replayed" active={active} idPrefix={TAB_PREFIX}>
                  <RetestReplayed data={data} run={run} />
                </TabPanel>
              </>
            )}

            <TabPanel id="checked" active={active} idPrefix={TAB_PREFIX}>
              <LimitsStrip record={rec} kind={run.kind} auditLine={audit} />
              {usesOwaspLLM(data) && owaspLLMAttribution(data.vocab) !== "" && (
                <p className="m-0 mt-3 break-words text-[11px] text-fg-3" data-testid="assess-owasp-attribution">
                  {owaspLLMAttribution(data.vocab)}
                </p>
              )}
            </TabPanel>
          </>
        )}
      </div>
      </AssessRecordingContext.Provider>
      </AssessReplayContext.Provider>
      </AssessRetestContext.Provider>
      </AssessFixContext.Provider>
      </MakerProvider>
    </Modal>
  );
}
