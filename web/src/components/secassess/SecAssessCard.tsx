import { useCallback, useEffect, useId, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Play } from "lucide-react";
import { Button, Callout, Card, InfoDisclosure, Pill, Skeleton, TooltipSpan } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { useApi } from "@/lib/useApi";
import { useGovernance } from "@/lib/governance";
import { apiReason, fetchJSON } from "@/lib/api";
import type { SecurityProject, SecurityStatus } from "@/lib/codeSecurity";
import {
  ASSESS_EMPTY,
  ASSESS_LIST_PATH,
  assessModeTone,
  assessPolling,
  assessRunsUnreadableWords,
  type AssessKind,
  type AssessList,
  type AssessRun,
} from "@/lib/secAssess";
import { cardKinds, retestKindOf, type RetestRequest } from "@/lib/secAssessRetest";
import { modelOpenable } from "@/lib/secAssessModel";
import { BOX_KIND, BOX_SANDBOXES_LINK, BOX_SANDBOXES_PATH } from "@/lib/secAssessBox";
import {
  ASSESS_BLOCKED_PREFIX,
  ASSESS_BLOCK_LIFTABLE_NOTE,
  ASSESS_CARD_INTRO,
  ASSESS_ITEM_PARAM,
  ASSESS_RUN_PARAM,
  assessBlockLiftable,
  assessDisabledFix,
  assessKindBrief,
  assessKindMore,
  assessStartReasons,
  type AssessMoreLine,
  type AssessStartReason,
} from "@/lib/secAssessCard";
import { DUE_KIND, DUE_PLAN_PATH, dueReadyOf, type AssessReady, type DuePlan } from "@/lib/secAssessDue";
import { GatedLink } from "@/components/GatedLink";
import { AssessDueBlock } from "./AssessDue";
import { AssessApiResults } from "./AssessApiResults";
import { AssessApiTest } from "./AssessApiTest";
import { AssessBoxPlan } from "./AssessBoxPlan";
import { AssessLLMRTPlan } from "./AssessLLMRTPlan";
import { AssessModelView } from "./AssessModelView";
import { AssessPlanDialog } from "./AssessPlanDialog";
import { AssessReportDialog } from "./AssessReportDialog";
import { AssessRunsList } from "./AssessRunsList";
import { AssessSettingLink } from "./AssessSettingLink";
import { AssessReasonFix, type FixButtons } from "./AssessReasonFix";
import { fixKeyOf, fixRowOf } from "@/lib/secAssessFixes";
import { apiFormOfRun, type ApiForm } from "@/lib/secAssessApi";

// SecAssessCard is the Code security Overview's "Security assessments" card
// (docs/plans/security-assessments-module-plan-2026-11-13.md section 5): the
// assessment kinds the module offers, each with its mode and a Start button
// that opens the plan, the kind that has no agent-shaped launch with why not
// and where to look instead, and the recent runs. It is the module's one
// entry point on the page. Hidden when the route is not installed (Code
// security compiled out, or a daemon without the module).
//
// The runs list refreshes every 15 s while a run can still receive a result
// file, so a report the agent writes shows up without a reload.

const POLL_MS = 15_000;
/** While an Observer-run job is sending requests its count moves every second or two, so the list is read often, and only then. */
const RUNNER_POLL_MS = 3_000;

/**
 * KindRow is one assessment kind: its title and mode, one short line, the reasons Start is off when it is (the button is off
 * whenever the list already says the kind cannot start or is off, with the reason said beside it and as the button's hint), and a
 * "More" holding the longer explanation (closed by default; the statement of what leaves the machine is in it in full).
 */
export function KindRow({
  kind,
  reasons,
  liftable = false,
  onStart,
  moreOpen = false,
  fixButtons,
}: {
  kind: AssessKind;
  /** Every reason Start is off (assessStartReasons); empty means Start is on offer. */
  reasons: AssessStartReason[];
  /** The kind's block is one the plan's own tick can lift: Start stays on and the row says the plan decides. */
  liftable?: boolean;
  onStart: (k: AssessKind) => void;
  /** Starts with "More" open (tests read the statements behind it). */
  moreOpen?: boolean;
  /** The buttons the card can press for a refusal row (family start of the table of fixes): Check again re-reads the list. */
  fixButtons?: FixButtons;
}) {
  const [explain, setExplain] = useState(false);
  const whyId = useId();
  const canStart = reasons.length === 0;
  const more = kind.launchable ? assessKindMore(kind) : [];
  const fix = assessDisabledFix(kind);
  // The row of the table of fixes for the code the machine's refusal carries ("" when it carries none or has no row).
  const blockedFix = kind.blocked_code && fixRowOf(fixKeyOf("start", kind.blocked_code)) ? fixKeyOf("start", kind.blocked_code) : "";
  const startBtn = (
    <Button size="sm" variant="secondary" iconLeft={Play} disabled={!canStart} aria-describedby={!canStart ? whyId : undefined} onClick={() => onStart(kind)}>
      Start
    </Button>
  );
  return (
    <li className="space-y-1.5 border-b border-line-1 py-2.5 last:border-b-0" data-testid="assess-kind">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 flex-1 basis-64 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-fg-1">{kind.title}</span>
            <Pill variant={assessModeTone(kind)} case="none">
              {kind.mode}
            </Pill>
          </div>
          <p className="m-0 text-[12px] text-fg-2" data-testid="assess-kind-brief">
            {assessKindBrief(kind)}
          </p>
          {/* Why Start is off, in words beside it (a touch screen has no hover), one line per reason; the button points at this block. */}
          {!canStart && (
            <div id={whyId} className="space-y-0.5" data-testid="assess-kind-reasons">
              {reasons.map((r) => (
                <div key={r.code}>
                  <p className={r.code === "blocked" ? "m-0 text-[11.5px] text-warn" : "m-0 text-[11.5px] text-fg-3"} data-testid={REASON_TESTID[r.code]}>
                    {r.text}
                    {/* The reason sits beside the place that fixes it: the switch in Settings, or the hosted sandboxes in Terminals. */}
                    {r.code === "disabled" && fix?.kind === "setting" && (
                      <>
                        {" "}
                        <AssessSettingLink settingKey={fix.key} />
                      </>
                    )}
                    {r.code === "disabled" && fix?.kind === "sandboxes" && (
                      <>
                        {" "}
                        <GatedLink to={BOX_SANDBOXES_PATH} className="text-accent hover:underline" data-testid="assess-kind-sandboxes-link">
                          {BOX_SANDBOXES_LINK}
                        </GatedLink>
                      </>
                    )}
                  </p>
                  {/* A block the machine puts on this kind says what to change and where. */}
                  {r.code === "blocked" && blockedFix !== "" && <AssessReasonFix fix={blockedFix} buttons={fixButtons} />}
                </div>
              ))}
            </div>
          )}
          {/* A block the plan may lift stays said, with Start on: the plan is where the developer ticks the wider network. */}
          {liftable && kind.launchable && kind.blocked && (
            <div>
              <p className="m-0 text-[11.5px] text-warn" data-testid="assess-kind-blocked">
                {`${ASSESS_BLOCKED_PREFIX}${kind.blocked}`}
                <span className="block text-fg-3" data-testid="assess-kind-liftable">
                  {ASSESS_BLOCK_LIFTABLE_NOTE}
                </span>
              </p>
              {blockedFix !== "" && <AssessReasonFix fix={blockedFix} buttons={fixButtons} />}
            </div>
          )}
          {more.length > 0 && (
            <InfoDisclosure summary="More" className="mt-0.5" defaultOpen={moreOpen}>
              <div className="space-y-1.5" data-testid="assess-kind-more">
                {more.map((l) => (
                  <p key={l.id} className="m-0" data-testid={MORE_TESTID[l.id](kind)}>
                    {l.text}
                  </p>
                ))}
              </div>
            </InfoDisclosure>
          )}
        </div>
        {kind.launchable ? (
          canStart ? (
            startBtn
          ) : (
            <TooltipSpan content={reasons[0]?.text ?? ""}>{startBtn}</TooltipSpan>
          )
        ) : (
          <Button size="sm" variant="ghost" aria-expanded={explain} onClick={() => setExplain((v) => !v)}>
            {explain ? "Hide" : "Why not?"}
          </Button>
        )}
      </div>
      {!kind.launchable && explain && (
        <Callout tone="info" title="Nothing to launch" className="mt-1">
          {kind.reason}
          {kind.pointer && <span className="mt-1 block text-fg-3">{kind.pointer}</span>}
        </Callout>
      )}
    </li>
  );
}

/** The test id of each reason line. */
const REASON_TESTID: Record<AssessStartReason["code"], string> = {
  disabled: "assess-kind-disabled",
  blocked: "assess-kind-blocked",
  terminal: "assess-kind-why",
  loading: "assess-kind-why",
  project: "assess-kind-why",
};

/** The test id of each statement behind "More" (the two Observer-run kinds' statements keep the ids they had on the row). */
const MORE_TESTID: Record<AssessMoreLine["id"], (k: AssessKind) => string> = {
  summary: () => "assess-kind-summary",
  how: () => "assess-kind-how",
  boundary: (k) => (k.box ? "assess-kind-box-boundary" : "assess-kind-boundary"),
};

/** RunsUnreadable is the callout over the runs list while the run record cannot
 *  be read: it names the file and the steps that free it. There is no button
 *  that moves the file; the developer renames it, and the words say what that
 *  costs. */
function RunsUnreadable({ file }: { file?: string }) {
  const w = assessRunsUnreadableWords(file);
  return (
    <Callout tone="warn" title="The run history could not be read">
      <div data-testid="assess-runs-unreadable">
        <p className="m-0">{w.line}</p>
        <InfoDisclosure summary="How to recover" defaultOpen className="mt-1.5">
          <div className="space-y-1.5">
            <p className="m-0 break-all" data-testid="assess-runs-unreadable-file">
              {w.where}
            </p>
            <p className="m-0">{w.effect}</p>
            <ol className="m-0 list-decimal space-y-0.5 pl-4" aria-label="Steps to recover">
              {w.steps.map((s) => (
                <li key={s}>{s}</li>
              ))}
            </ol>
            <p className="m-0" data-testid="assess-runs-unreadable-cost">
              {w.cost}
            </p>
          </div>
        </InfoDisclosure>
      </div>
    </Callout>
  );
}

export function SecAssessCard({ projects, openDue, onDueOpened }: { projects: SecurityProject[]; openDue?: string; onDueOpened?: () => void }) {
  const [polling, setPolling] = useState(false);
  const [runnerGoing, setRunnerGoing] = useState(false);
  const list = useApi<AssessList>(ASSESS_LIST_PATH, undefined, [], { refreshMs: polling ? (runnerGoing ? RUNNER_POLL_MS : POLL_MS) : 0 });
  // The page reads the project list a moment after it paints; the same read, through the same cache, tells the card whether an
  // empty list is an answer or only not here yet (it must not claim there is no project while the read is in flight).
  const status = useApi<SecurityStatus>("/api/security/status");
  const projectsLoading = projects.length === 0 && status.loading;
  useEffect(() => setRunnerGoing((list.data?.runs ?? []).some((r) => r.runner?.phase === "running" || r.box?.phase === "running")), [list.data]);
  useEffect(() => setPolling(assessPolling(list.data)), [list.data]);
  const [planKind, setPlanKind] = useState<AssessKind | null>(null);
  // A box run that stopped for its size or time is planned again on the same project, with the folder field in focus.
  const [planFrom, setPlanFrom] = useState<string | null>(null);
  // An agent run that ended without a result is started again on the same project: the plan of the same kind opens on it.
  const [againFrom, setAgainFrom] = useState<string | null>(null);
  // A run held for the organization, once approved: the plan opens on it.
  const [heldRun, setHeldRun] = useState<AssessRun | null>(null);
  const [reportRun, setReportRun] = useState<AssessRun | null>(null);
  const [modelRun, setModelRun] = useState<AssessRun | null>(null);
  // A link from the Findings list opens the run that found a finding, at that finding: `run` is the run id and `item` the finding's id in its result.
  // The two are read once the list is here and then taken off the address, so a later visit or reload does not reopen it.
  const [params, setParams] = useSearchParams();
  const [deepItem, setDeepItem] = useState<string | undefined>(undefined);
  const deepRun = params.get(ASSESS_RUN_PARAM);
  const deepItemParam = params.get(ASSESS_ITEM_PARAM);
  useEffect(() => {
    if (!deepRun || !list.data) return;
    const r = list.data.runs.find((x) => x.id === deepRun);
    if (r && modelOpenable(r)) {
      setDeepItem(deepItemParam ?? undefined);
      setModelRun(r);
    }
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete(ASSESS_RUN_PARAM);
        next.delete(ASSESS_ITEM_PARAM);
        return next;
      },
      { replace: true },
    );
  }, [deepRun, deepItemParam, list.data, setParams]);
  // An API access test run whose every check is open.
  const [apiRun, setApiRun] = useState<AssessRun | null>(null);
  // "Run the test again" on an API access test's model view: the plan opens with that run's file, address and record ids.
  const [apiAgain, setApiAgain] = useState<{ form: ApiForm; project: string } | null>(null);
  // A retest of earlier findings, chosen in a model view: its plan opens over that view.
  const [retestReq, setRetestReq] = useState<RetestRequest | null>(null);
  // Projects whose folder a plan dialog found not to be on this machine: the next dialog starts on a project that is here.
  const [missingFolders, setMissingFolders] = useState<ReadonlySet<string>>(() => new Set());
  const onMissingFolder = useCallback((hash: string) => setMissingFolders((prev) => (prev.has(hash) ? prev : new Set(prev).add(hash))), []);
  // A managed machine's sandbox network is its organization's setting, so a block on it is not one the plan can lift.
  const managed = useGovernance().data?.managed === true;
  // The Due reminder's ready plan (lane A8, beta): the last pen test's plan as data, opened in the normal start form. A link on the Overview or on a chip asks for it with ?due=<project>; reading it starts nothing.
  const [ready, setReady] = useState<AssessReady | null>(null);
  const [dueNote, setDueNote] = useState<{ text: string; fix: string; hash: string } | null>(null);
  const openedDue = useRef("");
  const penKind = list.data?.kinds.find((k) => k.id === DUE_KIND) ?? null;
  const readDuePlan = useCallback((hash: string) => {
    setDueNote(null);
    fetchJSON<DuePlan>(DUE_PLAN_PATH, { project: hash })
      .then((plan) => setReady(dueReadyOf(plan)))
      .catch((e: unknown) => setDueNote({ text: `The ready plan could not be read: ${apiReason(e)}`, fix: "ui_due_plan_unread", hash }));
  }, []);
  useEffect(() => {
    if (!openDue) {
      openedDue.current = "";
      return;
    }
    if (!list.data || openedDue.current === openDue) return;
    openedDue.current = openDue;
    onDueOpened?.();
    if (!penKind) {
      setDueNote({ text: "The pen test is not offered by this Observer, so there is no plan to open.", fix: "ui_due_kind_missing", hash: openDue });
      return;
    }
    readDuePlan(openDue);
  }, [openDue, list.data, penKind, onDueOpened, readDuePlan]);

  // Not installed (or a daemon without the route): nothing to show.
  if (list.notInstalled || list.status === 404) return null;
  const data = list.data;
  const heldKind = heldRun ? (data?.kinds.find((k) => k.id === heldRun.kind) ?? null) : null;
  const retestKind = retestKindOf(data?.kinds);
  const hasProject = projects.some((p) => !!p.root_path);

  return (
    <Card
      className="min-w-0 xl:col-span-2"
      title={<TitleWithHelp text="Security assessments" helpId="card.code_security_assess" />}
      sub={ASSESS_CARD_INTRO}
      stale={list.isStale}
    >
      <div className="min-w-0 space-y-3" data-testid="assess-card">
        {list.loading && !data && (
          <div className="space-y-2" role="status" aria-label="Loading the assessments">
            <p className="m-0 text-[12.5px] text-fg-3">Loading the assessments</p>
            <Skeleton className="h-16 w-full" />
          </div>
        )}
        {list.error && !data && (
          <div className="space-y-2">
            <p role="alert" className="m-0 text-[12.5px] text-danger">
              {`The assessments could not be read: ${apiReason(list.error)}`}
            </p>
            <Button size="sm" variant="secondary" onClick={list.reload}>
              Retry
            </Button>
          </div>
        )}
        {data && (
          <>
            <AssessDueBlock note={dueNote} onRetryNote={dueNote ? () => readDuePlan(dueNote.hash) : undefined} />
            <ul className="m-0 list-none p-0 text-[12.5px]" aria-label="Assessment kinds">
              {cardKinds(data.kinds).map((k) => {
                // Start is off whenever the list already says the kind cannot start or is off; an Observer-run kind needs no terminal.
                const input = { kind: k, launch: data.launch, hasProject, projectsLoading, managed };
                return <KindRow key={k.id} kind={k} reasons={assessStartReasons(input)} liftable={assessBlockLiftable(input)} onStart={setPlanKind} fixButtons={{ recheck: { run: list.reload } }} />;
              })}
            </ul>
            <div className="space-y-1.5">
              <h3 className="m-0 text-[12px] font-medium text-fg-2">Recent assessments</h3>
              {data.runs_unreadable && <RunsUnreadable file={data.runs_file} />}
              {data.runs.length === 0 ? (
                // An unreadable record is not "no assessments yet": the callout above says so.
                !data.runs_unreadable && (
                  <p className="m-0 text-[12px] text-fg-3" data-testid="assess-empty">
                    {ASSESS_EMPTY}
                  </p>
                )
              ) : (
                <AssessRunsList
                  runs={data.runs}
                  importAvailable={data.import_available}
                  onReport={setReportRun}
                  onModel={setModelRun}
                  onStartHeld={setHeldRun}
                  onApiResults={setApiRun}
                  onStartAgain={(r) => {
                    const k = data.kinds.find((x) => x.id === r.kind);
                    if (!k) return;
                    setAgainFrom(r.project_root_hash);
                    setPlanKind(k);
                  }}
                  onPlanAgain={(r) => {
                    const k = data.kinds.find((x) => x.id === BOX_KIND);
                    if (!k) return;
                    setPlanFrom(r.project_root_hash);
                    setPlanKind(k);
                  }}
                />
              )}
            </div>
          </>
        )}
      </div>
      {/* Mounted only while open: each open reads its own plan (the plan
          mints the run id) and each report read starts clean. */}
      {planKind && planKind.runner && (
        <AssessLLMRTPlan kind={planKind} projects={projects} runs={data?.runs} missingFolders={missingFolders} onMissingFolder={onMissingFolder} onClose={() => setPlanKind(null)} />
      )}
      {planKind && planKind.box && (
        <AssessBoxPlan
          kind={planKind}
          projects={projects}
          runs={data?.runs}
          initialProject={planFrom ?? undefined}
          focusFolder={planFrom !== null}
          missingFolders={missingFolders}
          onMissingFolder={onMissingFolder}
          onClose={() => {
            setPlanKind(null);
            setPlanFrom(null);
          }}
        />
      )}
      {planKind && planKind.apitest && (
        <AssessApiTest kind={planKind} projects={projects} runs={data?.runs} missingFolders={missingFolders} onMissingFolder={onMissingFolder} initial={apiAgain?.form} initialProject={apiAgain?.project} onClose={() => { setPlanKind(null); setApiAgain(null); }} />
      )}
      {apiRun && (
        <AssessApiResults
          run={apiRun}
          onClose={() => setApiRun(null)}
          onOpenPlan={() => {
            // A reason in the results points back at the plan: close the list and open the plan of the API test.
            const k = data?.kinds.find((x) => x.id === apiRun.kind);
            if (!k) return;
            setApiRun(null);
            setPlanFrom(apiRun.project_root_hash);
            setPlanKind(k);
          }}
        />
      )}
      {planKind && !planKind.runner && !planKind.box && !planKind.apitest && (
        <AssessPlanDialog
          kind={planKind}
          projects={projects}
          runs={data?.runs}
          launch={data?.launch ?? false}
          initialProject={againFrom ?? undefined}
          missingFolders={missingFolders}
          onMissingFolder={onMissingFolder}
          onClose={() => {
            setPlanKind(null);
            setAgainFrom(null);
          }}
        />
      )}
      {ready && penKind && (
        <AssessPlanDialog
          kind={penKind}
          ready={ready}
          projects={projects}
          runs={data?.runs}
          launch={data?.launch ?? false}
          missingFolders={missingFolders}
          onMissingFolder={onMissingFolder}
          onClose={() => setReady(null)}
        />
      )}
      {heldKind && heldRun && (
        <AssessPlanDialog
          kind={heldKind}
          heldRun={heldRun}
          projects={projects}
          launch={data?.launch ?? false}
          onClose={() => setHeldRun(null)}
        />
      )}
      {retestReq && retestKind && (
        <AssessPlanDialog
          kind={retestKind}
          retest={retestReq}
          projects={projects}
          runs={data?.runs}
          launch={data?.launch ?? false}
          onClose={() => setRetestReq(null)}
        />
      )}
      {reportRun && <AssessReportDialog run={reportRun} onClose={() => setReportRun(null)} />}
      {/* The model view reads the run from the list as it is now, so a check run while it is open shows. */}
      {modelRun && (
        <AssessModelView
          key={modelRun.id}
          run={data?.runs.find((r) => r.id === modelRun.id) ?? modelRun}
          runs={data?.runs ?? []}
          initialItem={deepItem}
          onClose={() => {
            setModelRun(null);
            setDeepItem(undefined);
          }}
          onRetest={retestKind ? setRetestReq : undefined}
          onOpenRun={(id) => {
            const r = data?.runs.find((x) => x.id === id);
            if (r) setModelRun(r);
          }}
          onPlanAgain={(kindId) => {
            const k = data?.kinds.find((x) => x.id === kindId);
            if (!k) return;
            setModelRun(null);
            setPlanKind(k);
          }}
          onRunAgain={(r) => {
            const k = data?.kinds.find((x) => x.id === r.kind);
            if (!k || !r.api) return;
            setApiAgain({ form: apiFormOfRun(r.api), project: r.project_root_hash });
            setModelRun(null);
            setPlanKind(k);
          }}
        />
      )}
    </Card>
  );
}
