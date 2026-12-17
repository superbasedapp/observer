import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Send } from "lucide-react";
import { Button, Callout, Input, Modal, Pill, Select, Skeleton } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { GatedLink } from "@/components/GatedLink";
import { apiCache, useApi } from "@/lib/useApi";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { projectLabel, type SecurityProject } from "@/lib/codeSecurity";
import {
  ASSESS_LAUNCH_PATH,
  ASSESS_LIST_PATH,
  ASSESS_REFUSED_ABOVE,
  assessModeTone,
  assessRefusalWords,
  type AssessKind,
  type AssessPlan,
  type AssessRun,
} from "@/lib/secAssess";
import {
  BOX_ENABLED_SETTING,
  BOX_FORM_EMPTY,
  BOX_PROFILES_PATH,
  BOX_HELD_WORDS,
  BOX_ISOLATION_SETTING,
  BOX_MINUTES_SETTING,
  BOX_SANDBOXES_LINK,
  BOX_SANDBOXES_PATH,
  BOX_STEPS_SETTING,
  BOX_UNAVAILABLE_FALLBACK,
  boxConfirmKey,
  boxFixFor,
  boxHeld,
  boxLaunchBody,
  boxPlanPath,
  boxProfileOfferWords,
  boxReviews,
  boxRowLine,
  boxRowNote,
  boxRunsCode,
  boxSentence,
  boxSettingsLines,
  boxStartBlocked,
  boxStepChoices,
  boxStepsAfterToggle,
  boxWaitingFor,
  type BoxForm,
  type BoxProfileOffer,
} from "@/lib/secAssessBox";
import { boxInstallsNeeded } from "@/lib/secAssessBoxInstall";
import { BoxHostsSection, BoxMinutesLine, BoxProfilesSection, BoxReviewSection, BoxRunInputs, BoxSourceSection } from "./AssessBoxExtra";
import { BoxInstallAll, BoxStepInstall, useBoxInstalls } from "./AssessBoxInstall";
import { AssessSettingLink } from "./AssessSettingLink";
import { useAssessFolderSkip, useAssessMissingFolders, useAssessStartProject } from "./useAssessStartProject";
import { SubHeading } from "./modelParts";

// AssessBoxPlan is the plan of the box assessment (lane P4-BOXASSESS): the
// project, the steps, the sandbox, who receives the copy and how much of the
// project it is, the sentences the person ticks, the settings in force, what a
// scan does not show, and the reason Start waits (said once, beside the button).
// It decides nothing: GET .../plan runs the server's rules B0 to B10 and this
// dialog shows the answer. A person starts the run and ticks that the files leave
// this machine; nothing is copied before they do, and an agent cannot start it.
//
// The files come from the project's folder or from a repository at one pinned commit
// that a separate fetch box brings back; the steps that run the project's own code (its
// tests, an app scan) and the model review each run in a box of their own, with their
// own tick, and the extra hosts those boxes may reach are named (AssessBoxExtra.tsx).
//
// The kind is Observer-run, so the primary button is "Start the box run" and
// there is no agent to choose and no terminal to open. Each open reads its own
// plan (the plan mints the run id); a read is made after the typing pauses.
//
// A checkbox follows the click at once: the ticked steps are the form's own, and
// the plan read after the pause only answers what the choice would copy. A plan
// opened from a run that stopped for its size ("Plan another run") starts on that
// run's project with the folder field focused; any other open starts with focus on
// the project, not on the help button in the title.

/** How long typing must pause before the plan is read again. */
const READ_DELAY_MS = 350;

/** The option that lets the rules choose a sandbox when exactly one can run the kind. */
const LET_RULES_CHOOSE = "Let superbased choose";

/** The words over a dashboard that has no box runner: the reason itself is in the note, said once, and the footer points at it. */
const UNAVAILABLE_TITLE = "Not available in this dashboard";

export function AssessBoxPlan({
  kind,
  projects,
  runs,
  onClose,
  readKey,
  initialProject,
  focusFolder = false,
  missingFolders,
  onMissingFolder,
}: {
  kind: AssessKind;
  projects: SecurityProject[];
  runs?: AssessRun[];
  onClose: () => void;
  /** Overrides the per-open read key (tests pin it). */
  readKey?: string;
  /** The project to open on (the run a person plans again from); the newest run's project when absent or not on this machine. */
  initialProject?: string;
  /** Put the keyboard in the folder field once the plan is read (a run that stopped for its size is planned again on a smaller folder). */
  focusFolder?: boolean;
  /** Projects whose folder is known not to be on this machine (the card remembers them): the picker does not start on one. */
  missingFolders?: ReadonlySet<string>;
  /** Told when this dialog learns a project's folder is not on this machine. */
  onMissingFolder?: (hash: string) => void;
}) {
  const options = useMemo(() => projects.filter((p) => !!p.root_path), [projects]);
  const { missing, learn } = useAssessMissingFolders(missingFolders, onMissingFolder);
  const startProject = useAssessStartProject(options, runs, missing, initialProject);
  const [picked, setPicked] = useState<string | null>(null);
  const project = options.find((p) => p.project_root_hash === picked) ?? startProject;

  const [form, setForm] = useState<BoxForm>(BOX_FORM_EMPTY);
  const [applied, setApplied] = useState<BoxForm>(BOX_FORM_EMPTY);
  const [confirmedFor, setConfirmedFor] = useState("");
  const [starting, setStarting] = useState(false);
  const [startErr, setStartErr] = useState("");
  // A launch an agent asked for is held until a person approves it: nothing started, and starting again would hold another.
  const [held, setHeld] = useState(false);
  // Creating the saved profiles the extra boxes are made from is a person's action; its answer says what it made.
  const [offering, setOffering] = useState(false);
  const [offerWords, setOfferWords] = useState("");
  const nonce = useRef(Math.random().toString(36).slice(2, 10));
  const key = readKey ?? nonce.current;
  const bodyRef = useRef<HTMLDivElement>(null);
  const reasonRef = useRef<HTMLDivElement>(null);
  const folderFocused = useRef(false);

  // The plan is read after typing pauses; a choice of step or sandbox applies at once.
  useEffect(() => {
    const t = setTimeout(() => setApplied(form), READ_DELAY_MS);
    return () => clearTimeout(t);
  }, [form]);

  // The dialog's own first focus is the help button in its title; the person is here to choose, so the project field takes it. The
  // modal moves focus in on the next frame, so this waits for the frame after it.
  useEffect(() => {
    if (focusFolder) return;
    let inner = 0;
    const outer = requestAnimationFrame(() => {
      inner = requestAnimationFrame(() => bodyRef.current?.querySelector<HTMLElement>('[data-testid="assess-project"]')?.focus({ preventScroll: true }));
    });
    return () => {
      cancelAnimationFrame(outer);
      cancelAnimationFrame(inner);
    };
  }, [focusFolder]);

  const path = project ? boxPlanPath(project.project_root_hash, applied, key) : null;
  const read = useApi<AssessPlan>(path);
  const plan: AssessPlan | null = read.data ?? null;
  // The picker left on the project it chose for itself learns from this read that the folder is not here and moves on.
  const skipping = useAssessFolderSkip({ auto: picked === null && initialProject === undefined, chosen: project?.project_root_hash, answered: plan?.project, options, missing, learn });
  const box = plan?.box;
  const reading = read.loading || read.isStale || read.isRefreshing || form !== applied || skipping;
  const stepChoices = boxStepChoices(box, form.steps);
  const noSteps = box !== undefined && stepChoices.every((s) => !s.checked);
  const checkedSteps = stepChoices.filter((s) => s.checked).map((s) => s.id);
  const repoSource = form.source === "repo";
  // A step whose program is missing offers its install beside the reason; the plan is read again when one ends (and once more after
  // the machine's facts are read afresh, a few seconds later).
  const installs = useBoxInstalls(boxInstallsNeeded(box?.steps, checkedSteps), () => {
    read.reload();
    window.setTimeout(() => read.reload(), 4500);
  });
  const stepInstall = new Map((box?.steps ?? []).map((s) => [s.id, s.install]));

  // A plan opened to choose a smaller folder puts the keyboard there as soon as the field exists.
  const folderShown = !!box && box.available && box.enabled;
  useEffect(() => {
    if (!focusFolder || folderFocused.current || !folderShown) return;
    let inner = 0;
    const outer = requestAnimationFrame(() => {
      inner = requestAnimationFrame(() => {
        const el = bodyRef.current?.querySelector<HTMLInputElement>('[data-testid="assess-box-subdir"]');
        if (!el) return;
        folderFocused.current = true;
        el.focus();
      });
    });
    return () => {
      cancelAnimationFrame(outer);
      cancelAnimationFrame(inner);
    };
  }, [focusFolder, folderShown]);

  const confirmKey = plan?.ok && project ? boxConfirmKey(project.project_root_hash, box) : "";
  const confirmed = confirmKey !== "" && confirmedFor === confirmKey;

  const whyId = useId();
  const waiting = boxStartBlocked({
    hasProject: !!project,
    plan: box,
    planOk: !!plan?.ok,
    planReason: plan?.reason,
    reading,
    confirmed,
    noSteps,
    waitingFor: boxWaitingFor(box, form),
  });
  const canStart = waiting === "" && !starting && !held;
  // A dashboard with no runner says why in the note; the footer points at it instead of saying it a third time.
  const unavailable = !!box && !box.available;
  const unavailableWhy = plan?.reason || BOX_UNAVAILABLE_FALLBACK;
  const footerWhy = unavailable ? ASSESS_REFUSED_ABOVE : waiting;
  const sandboxFix = boxFixFor(plan?.code) === "sandboxes" && !!box && box.available && box.enabled;
  const isolationFix = boxFixFor(plan?.code) === "isolation" && !!box && box.available && box.enabled;

  // After a start that was held or refused the keyboard stays in the dialog, on the reason beside the button.
  useEffect(() => {
    if (startErr || held) reasonRef.current?.focus({ preventScroll: true });
  }, [startErr, held]);

  async function start() {
    if (!plan || !box || !project) return;
    setStarting(true);
    setStartErr("");
    try {
      const answer = await fetchJSON<unknown>(ASSESS_LAUNCH_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(boxLaunchBody(project.project_root_hash, plan.run_id, box)),
      });
      // A launch an agent asked for is held until a person confirms it; nothing started, so the dialog stays and says so.
      if (boxHeld(answer)) {
        setHeld(true);
        return;
      }
      apiCache.invalidate(ASSESS_LIST_PATH);
      onClose();
    } catch (e) {
      setStartErr(assessRefusalWords(e) ?? apiReason(e));
    } finally {
      setStarting(false);
    }
  }

  // offer makes the saved profiles a plan needs (the run and fetch profiles, or one provider's review profile) on the chosen sandbox, then reads the plan again.
  async function offer(review?: string) {
    setOffering(true);
    setOfferWords("");
    try {
      const chosen = box?.rows.find((r) => r.chosen);
      const body: Record<string, string> = {};
      if (chosen) body.row = chosen.id;
      if (review) body.review = review;
      const out = await fetchJSON<{ profiles: BoxProfileOffer[] }>(BOX_PROFILES_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(body),
      });
      setOfferWords(boxProfileOfferWords(out.profiles));
      read.reload();
    } catch (e) {
      setOfferWords(assessRefusalWords(e) ?? apiReason(e));
    } finally {
      setOffering(false);
    }
  }

  function set(next: Partial<BoxForm>) {
    setForm((f) => ({ ...f, ...next }));
    setConfirmedFor("");
    setStartErr("");
    setHeld(false);
  }

  const startBtn = (
    <Button variant="primary" iconLeft={Send} loading={starting} disabled={!canStart} aria-describedby={waiting !== "" || held ? whyId : undefined} onClick={() => void start()}>
      {held ? "Waiting for your confirmation" : "Start the box run"}
    </Button>
  );

  const rowNotes = (box?.rows ?? []).map((r) => ({ id: r.id, note: boxRowNote(r) })).filter((r) => r.note !== "");

  return (
    <Modal
      open
      onClose={onClose}
      title={<TitleWithHelp text={kind.title} helpId="card.code_security_assess_box" />}
      subtitle={project ? `In ${projectLabel(project)}` : undefined}
      width={680}
      bodyClassName="px-5 py-4"
      footer={
        // The reason and both buttons share one row (the reason wraps above them on a narrow screen), so the reason is always beside the button it explains.
        <div className="flex w-full flex-wrap items-center justify-between gap-x-3 gap-y-2" data-testid="assess-box-footer">
          {(startErr || held || footerWhy) && (
            <div id={whyId} ref={reasonRef} tabIndex={-1} className="m-0 min-w-0 flex-1 basis-48 space-y-0.5 text-left text-[11.5px] outline-none" data-testid="assess-box-reason">
              {startErr ? (
                <p role="alert" className="m-0 text-danger" data-testid="assess-box-start-error">
                  {startErr}
                </p>
              ) : held ? (
                <p className="m-0 text-fg-2" data-testid="assess-box-held">
                  {BOX_HELD_WORDS}{" "}
                  <GatedLink to="/terminals" className="text-accent hover:underline" data-testid="assess-box-held-link">
                    Open the Terminals page
                  </GatedLink>
                </p>
              ) : (
                <>
                  <p className="m-0 text-fg-3">{footerWhy}</p>
                  {box && !box.enabled && (
                    <p className="m-0">
                      <AssessSettingLink settingKey={BOX_ENABLED_SETTING} />
                    </p>
                  )}
                  {sandboxFix && (
                    <p className="m-0">
                      <GatedLink to={BOX_SANDBOXES_PATH} className="text-accent hover:underline" data-testid="assess-box-reason-sandboxes-link">
                        {BOX_SANDBOXES_LINK}
                      </GatedLink>
                    </p>
                  )}
                  {isolationFix && (
                    <p className="m-0" data-testid="assess-box-reason-isolation-link">
                      <AssessSettingLink settingKey={BOX_ISOLATION_SETTING} />
                    </p>
                  )}
                </>
              )}
            </div>
          )}
          <div className="ml-auto flex shrink-0 items-center gap-2">
            <Button variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            {startBtn}
          </div>
        </div>
      }
    >
      <div className="space-y-4 text-[12.5px]" data-testid="assess-box-plan" ref={bodyRef}>
        {/* Why the plan cannot go ahead comes first, where the reader is: below the long introduction it was off the screen on a phone. */}
        {unavailable && (
          <div data-testid="assess-box-unavailable">
            <Callout tone="warn" title={UNAVAILABLE_TITLE}>
              {unavailableWhy}
            </Callout>
          </div>
        )}
        {box && box.available && !box.enabled && (
          <div data-testid="assess-box-off">
            <Callout tone="info" title="The box assessment is off">
              <span className="block">No box is made and no file leaves this machine while it is off. Turn it on in Settings, then plan again.</span>
              <span className="mt-1 block">
                <AssessSettingLink settingKey={BOX_ENABLED_SETTING} />
              </span>
            </Callout>
          </div>
        )}

        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <Pill variant={assessModeTone(kind)} case="none">
              {kind.mode}
            </Pill>
            <span className="text-fg-3">{`The run scans ${repoSource ? "a repository at one commit" : "a copy of your project"} in a box on a remote sandbox you chose.`}</span>
          </div>
          <p className="m-0 text-fg-1">{kind.summary}</p>
          {kind.note && (
            <p className="m-0 text-fg-3" data-testid="assess-box-note">
              {kind.note}
            </p>
          )}
        </div>

        {options.length === 0 ? (
          <p className="m-0 text-fg-2" data-testid="assess-no-project">
            No project with a folder on this machine is known yet. Work in a project with an agent first, then come back.
          </p>
        ) : (
          <Select
            label="Project"
            value={project?.project_root_hash ?? ""}
            onChange={(e) => {
              setPicked(e.target.value);
              setConfirmedFor("");
            }}
            data-testid="assess-project"
          >
            {options.map((p) => (
              <option key={p.project_root_hash} value={p.project_root_hash}>
                {projectLabel(p)}
              </option>
            ))}
          </Select>
        )}

        {read.loading && !read.data && (
          <div className="space-y-2" role="status" aria-label="Reading the plan">
            <p className="m-0 text-fg-3">Reading the plan</p>
            <Skeleton className="h-10 w-full" />
          </div>
        )}
        {read.error && !read.data && (
          <div className="space-y-2">
            <p role="alert" className="m-0 text-danger">
              {`The plan could not be read: ${apiReason(read.error)}`}
            </p>
            <Button size="sm" variant="secondary" onClick={read.reload}>
              Retry
            </Button>
          </div>
        )}

        {box && box.available && box.enabled && (
          <>
            <BoxSourceSection box={box} form={form} set={set} />

            <section aria-labelledby="box-steps" className="space-y-2" data-testid="assess-box-steps">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 id="box-steps" className="m-0 text-[12px] font-medium text-fg-2">
                  Steps
                </h3>
                <BoxInstallAll installs={installs} />
              </div>
              {installs.panel}
              <ul className="m-0 list-none space-y-1.5 p-0">
                {stepChoices.map((s) => (
                  <li key={s.id}>
                    <label className="flex cursor-pointer items-start gap-2 text-fg-1">
                      <input
                        type="checkbox"
                        className="mt-0.5"
                        checked={s.checked}
                        onChange={(e) => set({ steps: boxStepsAfterToggle(box, form.steps, s.id, e.target.checked) })}
                        data-testid={`assess-box-step-${s.id}`}
                      />
                      <span>
                        <span className="font-medium">{s.title}</span>
                        <span className="block text-fg-3">{s.words}</span>
                        {s.why !== "" && (
                          <span className="block text-warn" data-testid={`assess-box-step-why-${s.id}`}>
                            {`Will not run: ${s.why}`}
                          </span>
                        )}
                      </span>
                    </label>
                    {/* Beside the reason but outside the label: a button may not sit inside a checkbox's label. */}
                    {s.why !== "" && (
                      <div className="pl-6">
                        <BoxStepInstall installs={installs} id={stepInstall.get(s.id)} stepId={s.id} />
                      </div>
                    )}
                  </li>
                ))}
              </ul>
              {!repoSource && (
                <Input
                  label="Only this folder (optional)"
                  mono
                  placeholder="services/api"
                  value={form.subdir}
                  help="A folder inside the project. Only its files are copied, and the findings cite places relative to it. Leave it empty for the whole project."
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => set({ subdir: e.target.value })}
                  data-testid="assess-box-subdir"
                />
              )}
            </section>

            <BoxRunInputs box={box} steps={checkedSteps} form={form} set={set} />

            <section aria-labelledby="box-sandbox" className="space-y-2" data-testid="assess-box-sandbox">
              <h3 id="box-sandbox" className="m-0 text-[12px] font-medium text-fg-2">
                Sandbox
              </h3>
              {box.rows.length === 0 ? (
                <p className="m-0 text-fg-2" data-testid="assess-box-no-rows">
                  No hosted sandbox is connected on this machine.{" "}
                  <GatedLink to={BOX_SANDBOXES_PATH} className="text-accent hover:underline" data-testid="assess-box-sandbox-link">
                    {BOX_SANDBOXES_LINK}
                  </GatedLink>
                </p>
              ) : (
                <>
                  <Select
                    label="Where the box is made"
                    value={form.sandbox}
                    onChange={(e) => set({ sandbox: e.target.value })}
                    help="Only a sandbox that can make a box with no network, upload the copy, run the scanner and report the box's network and isolation back can run this. The others are listed below with the reason."
                    data-testid="assess-box-sandbox-pick"
                  >
                    <option value="">{LET_RULES_CHOOSE}</option>
                    {box.rows.map((r) => (
                      <option key={r.id} value={r.id} disabled={!r.eligible}>
                        {boxRowLine(r)}
                      </option>
                    ))}
                  </Select>
                  {/* A closed picker shows no more than its options, so a sandbox that cannot run this says why on the page, with the place that fixes it. */}
                  {rowNotes.length > 0 && (
                    <div className="space-y-1" data-testid="assess-box-row-notes">
                      <ul className="m-0 list-none space-y-0.5 p-0 text-[11.5px] text-fg-2">
                        {rowNotes.map((r) => (
                          <li key={r.id} data-testid="assess-box-row-note">
                            {r.note}
                          </li>
                        ))}
                      </ul>
                      <p className="m-0 text-[11.5px]">
                        <GatedLink to={BOX_SANDBOXES_PATH} className="text-accent hover:underline" data-testid="assess-box-sandbox-link">
                          {BOX_SANDBOXES_LINK}
                        </GatedLink>
                      </p>
                    </div>
                  )}
                </>
              )}
            </section>

            {boxReviews(checkedSteps) && <BoxReviewSection box={box} form={form} set={set} offering={offering} onOffer={(id) => void offer(id)} offerWords={offerWords} />}

            {(box.run_box === true || box.fetch_box === true || boxRunsCode(checkedSteps) || repoSource) && (
              <BoxHostsSection box={box} form={form} set={set} offering={offering} onOffer={() => void offer()} offerWords={offerWords} />
            )}

            <BoxProfilesSection box={box} offering={offering} onOffer={() => void offer()} offerWords={offerWords} />

            <BoxMinutesLine box={box} />

            {plan?.ok && box.provider && (
              <section className="space-y-2" data-testid="assess-box-ready">
                <SubHeading>What leaves this machine</SubHeading>
                <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2" data-testid="assess-box-consent-lines">
                  {box.consent.map((c) => (
                    <li key={c}>{boxSentence(c)}</li>
                  ))}
                </ul>
                <label className="flex min-w-0 cursor-pointer items-start gap-2 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-2" data-testid="assess-box-confirm">
                  <input type="checkbox" className="mt-0.5" checked={confirmed} onChange={(e) => setConfirmedFor(e.target.checked ? confirmKey : "")} />
                  <span className="min-w-0 text-fg-1 [overflow-wrap:anywhere]">{`I understand that a copy of this project leaves this machine for ${box.provider}, and I start this run.`}</span>
                </label>
              </section>
            )}

            <section className="space-y-1" data-testid="assess-box-settings">
              <SubHeading>Settings in force</SubHeading>
              <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
                {boxSettingsLines(box.settings, box.steps).map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
              <p className="m-0 flex flex-wrap gap-x-3 text-[11.5px] text-fg-3">
                <AssessSettingLink settingKey={BOX_ISOLATION_SETTING} />
                <AssessSettingLink settingKey={BOX_STEPS_SETTING} />
                <AssessSettingLink settingKey={BOX_MINUTES_SETTING} />
              </p>
            </section>

            <section className="space-y-1" data-testid="assess-box-limits">
              <SubHeading>What this measures and what it does not</SubHeading>
              <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
                {box.limits.map((l) => (
                  <li key={l}>{l}</li>
                ))}
              </ul>
            </section>
          </>
        )}
      </div>
    </Modal>
  );
}
