import { useEffect, useId, useState } from "react";
import { Play } from "lucide-react";
import { Button, Callout, Card, InfoDisclosure, Pill, Skeleton } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { useApi } from "@/lib/useApi";
import { apiReason } from "@/lib/api";
import type { SecurityProject } from "@/lib/codeSecurity";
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
import { HONEST_LIMITS } from "@/lib/secAssessModel";
import { BOX_ENABLED_SETTING, BOX_ISOLATION_SETTING, BOX_KIND, BOX_SANDBOXES_LINK, BOX_SANDBOXES_PATH, boxFixFor } from "@/lib/secAssessBox";
import { GatedLink } from "@/components/GatedLink";
import { AssessBoxPlan } from "./AssessBoxPlan";
import { AssessLLMRTPlan } from "./AssessLLMRTPlan";
import { AssessModelView } from "./AssessModelView";
import { AssessPlanDialog } from "./AssessPlanDialog";
import { AssessReportDialog } from "./AssessReportDialog";
import { AssessRunsList } from "./AssessRunsList";
import { AssessSettingLink } from "./AssessSettingLink";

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

/** What the LLM red team measures and what it does not, said on its row before anything is started (the kind's first honest limit). */
const LLMRT_BOUNDARY = HONEST_LIMITS.find((l) => l.id === "l21")?.text ?? "";

/** What the box assessment sends and what it does not, said on its row before anything is started. */
const BOX_BOUNDARY = "A copy of your project goes to the sandbox provider you choose, and only after you read the plan and confirm it. The scan box has no network and never runs the code. The tests and the app scan run the project's own code in a separate run box, and a model review sends files to the model provider you pick. A scan that reports nothing does not show there is nothing.";

function KindRow({
  kind,
  canStart,
  startWhy,
  onStart,
}: {
  kind: AssessKind;
  canStart: boolean;
  /** Why Start is disabled ("" when it is not). */
  startWhy: string;
  onStart: (k: AssessKind) => void;
}) {
  const [explain, setExplain] = useState(false);
  const whyId = useId();
  const startBtn = (
    <Button size="sm" variant="secondary" iconLeft={Play} disabled={!canStart} aria-describedby={!canStart && startWhy ? whyId : undefined} onClick={() => onStart(kind)}>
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
          <p className="m-0 text-[12px] text-fg-2">{kind.summary}</p>
          {kind.launchable && kind.blocked && (
            <p className="m-0 text-[11.5px] text-warn" data-testid="assess-kind-blocked">
              {`Cannot start on this machine right now: ${kind.blocked}`}
            </p>
          )}
          {/* An Observer-run kind says why it cannot be planned (it is off, or this process has no sender); the Start button is still there to read the plan. */}
          {/* An Observer-run kind says what it measures before anything is started, not only in its plan. */}
          {kind.runner && (
            <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-kind-boundary">
              {LLMRT_BOUNDARY}
            </p>
          )}
          {/* Why Start is greyed, in words beside it: a touch screen has no hover. */}
          {kind.launchable && !canStart && startWhy && (
            <p id={whyId} className="m-0 text-[11.5px] text-fg-3" data-testid="assess-kind-why">
              {startWhy}
            </p>
          )}
          {/* The box assessment says before anything is started that the project's files go to the sandbox you choose, not only in its plan. */}
          {kind.box && (
            <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-kind-box-boundary">
              {BOX_BOUNDARY}
            </p>
          )}
          {kind.launchable && (kind.runner || kind.box) && kind.disabled && (
            <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-kind-disabled">
              {kind.disabled}
              {/* The reason sits beside the place that fixes it: the switch in Settings, or the hosted sandboxes in Terminals. */}
              {kind.box && boxFixFor(kind.disabled_code) === "setting" && (
                <>
                  {" "}
                  <AssessSettingLink settingKey={BOX_ENABLED_SETTING} />
                </>
              )}
              {kind.box && boxFixFor(kind.disabled_code) === "isolation" && (
                <>
                  {" "}
                  <AssessSettingLink settingKey={BOX_ISOLATION_SETTING} />
                </>
              )}
              {kind.box && boxFixFor(kind.disabled_code) === "sandboxes" && (
                <>
                  {" "}
                  <GatedLink to={BOX_SANDBOXES_PATH} className="text-accent hover:underline" data-testid="assess-kind-sandboxes-link">
                    {BOX_SANDBOXES_LINK}
                  </GatedLink>
                </>
              )}
            </p>
          )}
        </div>
        {kind.launchable ? (
          startBtn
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

export function SecAssessCard({ projects }: { projects: SecurityProject[] }) {
  const [polling, setPolling] = useState(false);
  const [runnerGoing, setRunnerGoing] = useState(false);
  const list = useApi<AssessList>(ASSESS_LIST_PATH, undefined, [], { refreshMs: polling ? (runnerGoing ? RUNNER_POLL_MS : POLL_MS) : 0 });
  useEffect(() => setRunnerGoing((list.data?.runs ?? []).some((r) => r.runner?.phase === "running" || r.box?.phase === "running")), [list.data]);
  useEffect(() => setPolling(assessPolling(list.data)), [list.data]);
  const [planKind, setPlanKind] = useState<AssessKind | null>(null);
  // A box run that stopped for its size or time is planned again on the same project, with the folder field in focus.
  const [planFrom, setPlanFrom] = useState<string | null>(null);
  // A run held for the organization, once approved: the plan opens on it.
  const [heldRun, setHeldRun] = useState<AssessRun | null>(null);
  const [reportRun, setReportRun] = useState<AssessRun | null>(null);
  const [modelRun, setModelRun] = useState<AssessRun | null>(null);
  // A retest of earlier findings, chosen in a model view: its plan opens over that view.
  const [retestReq, setRetestReq] = useState<RetestRequest | null>(null);

  // Not installed (or a daemon without the route): nothing to show.
  if (list.notInstalled || list.status === 404) return null;
  const data = list.data;
  const heldKind = heldRun ? (data?.kinds.find((k) => k.id === heldRun.kind) ?? null) : null;
  const retestKind = retestKindOf(data?.kinds);
  const hasProject = projects.some((p) => !!p.root_path);
  const startWhy = !data
    ? "Reading the assessments"
    : !data.launch
      ? "This dashboard cannot start a terminal"
      : !hasProject
        ? "No project with a folder on this machine is known yet"
        : "";

  return (
    <Card
      className="min-w-0 xl:col-span-2"
      title={<TitleWithHelp text="Security assessments" helpId="card.code_security_assess" />}
      sub="Choose one assessment of a project. An agent works in a terminal you can watch and writes a report and its results into the project, and you read the report and import the findings here. The LLM red team has no agent: it sends a fixed set of attacks from this machine to one of your own AI apps and has nothing to import. The box assessment has no agent either: after you confirm, it scans a copy of your project in a box on a remote sandbox you chose, and the findings can be imported."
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
            <ul className="m-0 list-none p-0 text-[12.5px]" aria-label="Assessment kinds">
              {cardKinds(data.kinds).map((k) => {
                // An Observer-run kind needs no terminal: it starts whether or not this dashboard can open one, and it is planned (not refused) while it is off, so the plan can say how to turn it on.
                const why = k.runner || k.box ? (hasProject ? "" : startWhy === "This dashboard cannot start a terminal" ? "No project with a folder on this machine is known yet" : startWhy) : startWhy;
                return <KindRow key={k.id} kind={k} canStart={why === ""} startWhy={why} onStart={setPlanKind} />;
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
      {planKind && planKind.runner && <AssessLLMRTPlan kind={planKind} projects={projects} runs={data?.runs} onClose={() => setPlanKind(null)} />}
      {planKind && planKind.box && (
        <AssessBoxPlan
          kind={planKind}
          projects={projects}
          runs={data?.runs}
          initialProject={planFrom ?? undefined}
          focusFolder={planFrom !== null}
          onClose={() => {
            setPlanKind(null);
            setPlanFrom(null);
          }}
        />
      )}
      {planKind && !planKind.runner && !planKind.box && (
        <AssessPlanDialog kind={planKind} projects={projects} runs={data?.runs} launch={data?.launch ?? false} onClose={() => setPlanKind(null)} />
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
          onClose={() => setModelRun(null)}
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
        />
      )}
    </Card>
  );
}
