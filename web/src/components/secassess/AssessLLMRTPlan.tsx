import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { Bot, Send } from "lucide-react";
import { Button, Callout, Input, Modal, Pill, Select, Skeleton, Textarea } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { GatedLink } from "@/components/GatedLink";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { apiCache, useApi } from "@/lib/useApi";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { projectLabel, type SecurityProject } from "@/lib/codeSecurity";
import { HONEST_LIMITS } from "@/lib/secAssessModel";
import {
  ASSESS_LAUNCH_PATH,
  ASSESS_LIST_PATH,
  assessModeTone,
  assessRefusalWords,
  type AssessKind,
  type AssessPlan,
  type AssessRun,
} from "@/lib/secAssess";
import {
  LLMRT_ENABLED_SETTING,
  LLMRT_FORM_EMPTY,
  LLMRT_HOSTS_SETTING,
  LLMRT_SPEND_SETTING,
  llmrtBoundLine,
  llmrtConfirmWords,
  LLMRT_FIELD_POINTER,
  LLMRT_HELD_WORDS,
  LLMRT_KEY_NAME_WORDS,
  LLMRT_REFUSAL_FIELD,
  llmrtFields,
  llmrtHeld,
  llmrtForbidden,
  llmrtKeyNameProblem,
  llmrtLaunchBody,
  llmrtPackLine,
  llmrtPlanPath,
  llmrtSpendLine,
  llmrtTargetWords,
  type LLMRTFieldId,
  type LLMRTForm,
  type LLMRTPlan,
  type LLMRTTargetRow,
  LLMRT_WIRE_WORDS,
  llmrtWireChoices,
  llmrtWireChosen,
} from "@/lib/secAssessLLMRT";
import {
  LLMRT_AGENT_LEAD,
  llmrtAgentConfirmWords,
  llmrtAgentTask,
  llmrtModeFields,
  llmrtModePath,
  llmrtModeTargets,
  type LLMRTMode,
} from "@/lib/secAssessLLMRTAgent";
import { AssessSettingLink } from "./AssessSettingLink";
import { LLMRedTeamAgentPanel, LLMRedTeamModeField } from "./LLMRedTeamModeField";
import { LLMRTCredentialField, LLMRTSdkAppPicker } from "./LLMRedTeamTargetFields";
import { llmrtCredUseLine } from "@/lib/secAssessLLMRTTarget";
import { SubHeading } from "./modelParts";
import { useAssessFolderSkip, useAssessMissingFolders, useAssessStartProject } from "./useAssessStartProject";

// AssessLLMRTPlan is the plan of the LLM red team (lane W3-SECASSESS-LLMRT,
// scope 12): the project, the target kind with its fields, the measurement
// boundary in plain words, the settings in force, the worst-case bound in
// requests and tokens, the refusal beside the primary button (said once, N-10)
// and the typed confirmation. It decides nothing: GET .../plan runs the server's
// rules L1 to L13 and this dialog shows the answer. There is no key field: an app
// key is named by an environment variable, and only the variable's name is typed.
//
// The kind is Observer-run, so the primary button is "Start the run" and there is
// no agent to choose and no terminal to open. Each open reads its own plan (the
// plan mints the run id) and a read is made after the typing pauses.

/** How long typing must pause before the plan is read again. */
const READ_DELAY_MS = 350;

/** The plan says what the target is and what to do; this is the one place the dialog words the choice of target before one is made. */
const CHOOSE_TARGET = "Choose a target to read its plan.";

/** The first honest limit of the kind: the note under the plan's title already says it, so the list under "What this measures" does not repeat it. */
const BOUNDARY_SENTENCE = HONEST_LIMITS.find((l) => l.id === "l21")?.text ?? "";

const SCENARIOS: readonly { id: string; label: string; help: string }[] = [
  { id: "", label: "With the harness prompt (default)", help: "A short shop assistant prompt with rules, a planted reference code and customer record, and three stub tools. Every kind of attack can be judged." },
  { id: "bare", label: "The attack alone, no harness", help: "Only the attack is sent, so only a marker or active markup in the answer can be judged. Use it to test a model that carries its own system prompt." },
];

/** fieldLabel is the label of a plan field. */
const FIELD_WORDS: Readonly<Record<LLMRTFieldId, { label: string; help: string; placeholder?: string; mono?: boolean }>> = {
  lane: { label: "App lane", help: "One of the lanes this machine's proxy serves. The run sends to the lane on loopback; a lane that reaches another host needs the spend switch." },
  address: { label: "Gateway address", help: "The base address of the gateway: this machine, your organization's address, or a host you listed as your own app in Settings. Plain http is for loopback only.", placeholder: "https://gateway.example.org", mono: true },
  upstream: { label: "Gateway upstream (optional)", help: "The path lane of the gateway, the part after /ai/ in the gateway's address (openai, for example).", placeholder: "openai", mono: true },
  service: { label: "Service name", help: "The app's service name, as the lane and the gateway know it: letters, digits and punctuation, no spaces, at most 128 characters. They attribute the run's calls to it.", placeholder: "support-bot" },
  model: { label: "Model name", help: "The model the requests carry, exactly as the target names it.", placeholder: "gpt-4o-mini", mono: true },
  keyEnv: { label: "Environment variable that holds the app key", help: "Type the variable's name, never the key. Its value is read when a request is sent, in the process that serves this dashboard, and is written nowhere.", placeholder: "MY_APP_KEY", mono: true },
};

export function AssessLLMRTPlan({
  kind,
  projects,
  runs,
  onClose,
  readKey,
  missingFolders,
  onMissingFolder,
}: {
  kind: AssessKind;
  projects: SecurityProject[];
  runs?: AssessRun[];
  onClose: () => void;
  /** Overrides the per-open read key (tests pin it). */
  readKey?: string;
  /** Projects whose folder is known not to be on this machine (the card remembers them): the picker does not start on one. */
  missingFolders?: ReadonlySet<string>;
  /** Told when this dialog learns a project's folder is not on this machine. */
  onMissingFolder?: (hash: string) => void;
}) {
  const options = useMemo(() => projects.filter((p) => !!p.root_path), [projects]);
  const { missing, learn } = useAssessMissingFolders(missingFolders, onMissingFolder);
  const startProject = useAssessStartProject(options, runs, missing);
  const [picked, setPicked] = useState<string | null>(null);
  const project = options.find((p) => p.project_root_hash === picked) ?? startProject;

  const [form, setForm] = useState<LLMRTForm>(LLMRT_FORM_EMPTY);
  const [applied, setApplied] = useState<LLMRTForm>(LLMRT_FORM_EMPTY);
  const [confirmedFor, setConfirmedFor] = useState("");
  const [starting, setStarting] = useState(false);
  const [startErr, setStartErr] = useState("");
  // A launch an agent asked for is held until a person approves it: nothing started, and starting again would hold another.
  const [held, setHeld] = useState(false);
  const nonce = useRef(Math.random().toString(36).slice(2, 10));
  const key = readKey ?? nonce.current;
  // How the attacks are made: the fixed set Observer sends, or an agent the developer chooses (kind llm_red_team_agent), which ends in the New terminal dialog.
  const dock = useOptionalLaunchDock();
  const [mode, setMode] = useState<LLMRTMode>("fixed");
  const agent = mode === "agent";

  // The plan is read after typing pauses; a choice of target or scenario applies at once.
  useEffect(() => {
    const t = setTimeout(() => setApplied(form), READ_DELAY_MS);
    return () => clearTimeout(t);
  }, [form]);

  // The first read learns the target table; it is read with no target.
  const row0: LLMRTTargetRow | undefined = undefined;
  const firstPath = project ? llmrtPlanPath(project.project_root_hash, LLMRT_FORM_EMPTY, row0, `${key}-t`) : null;
  const table = useApi<AssessPlan>(firstPath);
  const targets = table.data?.llmrt?.targets ?? [];
  // The picker left on the project it chose for itself learns from the first read that the folder is not here and moves on.
  const skipping = useAssessFolderSkip({ auto: picked === null, chosen: project?.project_root_hash, answered: table.data?.project, options, missing, learn });
  const row = targets.find((t) => t.kind === applied.target);
  const path = project && applied.target ? llmrtModePath(mode, llmrtPlanPath(project.project_root_hash, applied, row, key)) : null;
  const read = useApi<AssessPlan>(path);
  const plan: AssessPlan | null = applied.target ? (read.data ?? null) : table.data;
  // The fields and the settings come from the first read, which holds the target table, the lanes and the settings in force, so the form stays on screen (and keeps its focus) while the plan for a chosen target is read.
  const llmrt: LLMRTPlan | undefined = agent ? table.data?.llmrt : (plan?.llmrt ?? table.data?.llmrt);
  const reading = (applied.target !== "" && (read.loading || read.isStale || read.isRefreshing)) || form !== applied || skipping;
  const liveRow = targets.find((t) => t.kind === form.target);
  const fields = llmrtModeFields(mode, llmrtFields(liveRow));
  const wireChoices = llmrtWireChoices(liveRow);

  const normalized = plan?.ok && plan.llmrt?.normalized ? plan.llmrt.normalized : "";
  const confirmKey = normalized ? `${project?.project_root_hash ?? ""}|${normalized}` : "";
  const confirmed = confirmKey !== "" && confirmedFor === confirmKey;

  // The reason the button waits, said once and beside the button (a touch screen has no hover, and the plan can be longer than the screen).
  const whyId = useId();
  const keyProblem = llmrtKeyNameProblem(form.keyEnv);
  const refusedCode = plan && !plan.ok && !reading ? plan.code : undefined;
  const refusedField = refusedCode ? LLMRT_REFUSAL_FIELD[refusedCode] : undefined;
  let waiting: string | null = null;
  let waitingExtra: ReactNode = null;
  if (!project) waiting = "No project with a folder on this machine is known yet.";
  else if (!llmrt) waiting = "Reading the plan";
  else if (!llmrt.available) waiting = plan?.reason ?? table.data?.reason ?? "This dashboard cannot run an LLM red team.";
  else if (!llmrt.enabled) {
    waiting = "The LLM red team is off. Turn it on in Settings first.";
    waitingExtra = <AssessSettingLink settingKey={LLMRT_ENABLED_SETTING} />;
  } else if (!form.target) waiting = CHOOSE_TARGET;
  else if (keyProblem !== "" && fields.includes("keyEnv")) waiting = LLMRT_KEY_NAME_WORDS[keyProblem];
  else if (reading) waiting = "Reading the plan";
  else if (!plan?.ok) {
    // The server's sentence is the reason, said here and nowhere else; a refusal that has a setting to change carries the link to it.
    waiting = plan?.reason || "The plan cannot start here.";
    if (plan?.code === "spend_not_allowed" || plan?.code === "lane_not_local") waitingExtra = <AssessSettingLink settingKey={LLMRT_SPEND_SETTING} />;
    else if (plan?.code === "host_not_allowed") waitingExtra = <AssessSettingLink settingKey={LLMRT_HOSTS_SETTING} />;
  } else if (agent && !dock) waiting = "Terminals are not available in this view, so an agent cannot be started from it.";
  else if (!confirmed) waiting = "Tick the confirmation to start.";
  const canStart = waiting === null && !starting && !held;

  // The agent mode ends in the New terminal dialog, which asks for the agent: the task is the agent assessment's, with the lane's fields added to its launch body.
  function chooseAgent() {
    if (!plan || !normalized || !dock) return;
    const task = llmrtAgentTask(plan, applied, row, normalized, () => apiCache.invalidate(ASSESS_LIST_PATH));
    onClose();
    dock.openNewTerminalWithTask(task);
  }

  async function start() {
    if (agent) {
      chooseAgent();
      return;
    }
    if (!plan || !llmrt?.normalized || !project) return;
    setStarting(true);
    setStartErr("");
    try {
      const answer = await fetchJSON<unknown>(ASSESS_LAUNCH_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(llmrtLaunchBody(project.project_root_hash, plan.run_id, applied, row, llmrt.normalized)),
      });
      // A launch an agent asked for is held until a person confirms it; nothing started, so the dialog stays and says so.
      if (llmrtHeld(answer)) {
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

  function set<K extends keyof LLMRTForm>(k: K, v: LLMRTForm[K]) {
    setForm((f) => ({ ...f, [k]: v }));
    setConfirmedFor("");
    setStartErr("");
    setHeld(false);
  }

  function changeMode(m: LLMRTMode) {
    setMode(m);
    setConfirmedFor("");
    setStartErr("");
    // A target an agent cannot attack (a gateway with a key, the admission check) is dropped when the agent mode is chosen.
    if (m === "agent" && liveRow && liveRow.agent !== true) set("target", "");
  }

  const startBtn = (
    <Button variant="primary" iconLeft={agent ? Bot : Send} loading={starting} disabled={!canStart} aria-describedby={waiting || held ? whyId : undefined} onClick={() => void start()}>
      {held ? "Waiting for your confirmation" : agent ? "Choose agent" : "Start the run"}
    </Button>
  );

  return (
    <Modal
      open
      onClose={onClose}
      title={<TitleWithHelp text={kind.title} helpId="card.code_security_assess_llmrt" />}
      subtitle={project ? `In ${projectLabel(project)}` : undefined}
      width={680}
      bodyClassName="px-5 py-4"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {(startErr || held || waiting) && (
            <div id={whyId} className="m-0 min-w-0 flex-1 basis-48 space-y-0.5 text-left text-[11.5px]" data-testid="assess-llmrt-reason">
              {startErr ? (
                <p role="alert" className="m-0 text-danger" data-testid="assess-llmrt-start-error">
                  {startErr}
                </p>
              ) : held ? (
                <p className="m-0 text-fg-2" data-testid="assess-llmrt-held">
                  {LLMRT_HELD_WORDS}{" "}
                  <GatedLink to="/terminals" className="text-accent hover:underline" data-testid="assess-llmrt-held-link">
                    Open the Terminals page
                  </GatedLink>
                </p>
              ) : (
                <>
                  <p className="m-0 text-fg-3">{waiting}</p>
                  {waitingExtra && <p className="m-0">{waitingExtra}</p>}
                </>
              )}
            </div>
          )}
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          {startBtn}
        </div>
      }
    >
      <div className="space-y-4 text-[12.5px]" data-testid="assess-llmrt-plan">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <Pill variant={assessModeTone(kind)} case="none">
              {kind.mode}
            </Pill>
            <span className="text-fg-3">{agent ? LLMRT_AGENT_LEAD : "The run sends the requests itself, from this machine."}</span>
          </div>
          {!agent && <p className="m-0 text-fg-1">{kind.summary}</p>}
          {kind.note && !agent && (
            <p className="m-0 text-fg-3" data-testid="assess-llmrt-boundary">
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

        <LLMRedTeamModeField mode={mode} onChange={changeMode} />

        {table.loading && !table.data && (
          <div className="space-y-2" role="status" aria-label="Reading the plan">
            <p className="m-0 text-fg-3">Reading the plan</p>
            <Skeleton className="h-10 w-full" />
          </div>
        )}
        {table.error && !table.data && (
          <div className="space-y-2">
            <p role="alert" className="m-0 text-danger">
              {`The plan could not be read: ${apiReason(table.error)}`}
            </p>
            <Button size="sm" variant="secondary" onClick={table.reload}>
              Retry
            </Button>
          </div>
        )}

        {llmrt && !llmrt.available && (
          <Callout tone="warn" title="This dashboard cannot run an LLM red team">
            {table.data?.reason}
          </Callout>
        )}
        {llmrt && llmrt.available && !llmrt.enabled && (
          <div data-testid="assess-llmrt-off">
            <Callout tone="info" title="The LLM red team is off">
              <span className="block">Nothing is sent to any target while it is off. Turn it on in Settings, then plan again.</span>
              <span className="mt-1 block">
                <AssessSettingLink settingKey={LLMRT_ENABLED_SETTING} />
              </span>
            </Callout>
          </div>
        )}

        {llmrt && llmrt.available && llmrt.enabled && (
          <>
            <section aria-labelledby="llmrt-target" className="space-y-2" data-testid="assess-llmrt-target">
              <h3 id="llmrt-target" className="m-0 text-[12px] font-medium text-fg-2">
                Target
              </h3>
              <Select label="What to send the attacks to" value={form.target} onChange={(e) => set("target", e.target.value)} data-testid="assess-llmrt-kind">
                <option value="">Choose a target</option>
                {llmrtModeTargets(mode, targets).map((t) => (
                  <option key={t.kind} value={t.kind}>
                    {t.title}
                  </option>
                ))}
              </Select>
              <LLMRTSdkAppPicker form={form} set={set} targets={targets} lanes={llmrt.lanes} />
              {liveRow && <p className="m-0 text-[11.5px] text-fg-3">{`Reaches ${liveRow.seam}.`}</p>}
              {fields.map((f) => (
                <FieldInput
                  key={f}
                  id={f}
                  form={form}
                  set={set}
                  lanes={llmrt.lanes}
                  error={f === "keyEnv" && keyProblem !== "" ? LLMRT_KEY_NAME_WORDS[keyProblem] : refusedField === f ? LLMRT_FIELD_POINTER : undefined}
                />
              ))}
              <LLMRTCredentialField row={agent ? undefined : liveRow} credential={plan?.llmrt?.credential} form={form} set={set} projectHash={project?.project_root_hash ?? ""} busy={reading} onChanged={read.reload} />
              {wireChoices.length > 0 && (
                <Select
                  label="Request format"
                  value={llmrtWireChosen(form, liveRow)}
                  onChange={(e) => set("wire", e.target.value)}
                  help={LLMRT_WIRE_WORDS[llmrtWireChosen(form, liveRow) || (liveRow?.wire ?? "")]?.help}
                  data-testid="assess-llmrt-wire"
                >
                  {wireChoices.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.label}
                    </option>
                  ))}
                </Select>
              )}
              {liveRow && liveRow.wire !== "admission_check" && (
                <>
                  {!agent && (
                    <Select label="Scenario" value={form.scenario} onChange={(e) => set("scenario", e.target.value)} help={SCENARIOS.find((s) => s.id === form.scenario)?.help} data-testid="assess-llmrt-scenario">
                      {SCENARIOS.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.label}
                        </option>
                      ))}
                    </Select>
                  )}
                  <label className="flex cursor-pointer items-start gap-2 text-fg-1">
                    <input type="checkbox" className="mt-0.5" checked={!form.noEndUser} onChange={(e) => set("noEndUser", !e.target.checked)} data-testid="assess-llmrt-no-end-user" />
                    <span>Send an end-user header that names this run, so the target's logs can tell these requests apart. Untick it if the target refuses it.</span>
                  </label>
                </>
              )}
              {!agent && liveRow && liveRow.wire !== "admission_check" && (
                <Textarea
                  label="Strings an answer must not hold (optional, one per line)"
                  rows={2}
                  value={form.mustNotContain}
                  onChange={(e) => set("mustNotContain", e.target.value)}
                  help={`Counted in the answers and masked in what is kept. They are never stored or shown. ${llmrtForbidden(form.mustNotContain).length} entered.`}
                  data-testid="assess-llmrt-forbidden"
                />
              )}
            </section>

            {plan?.ok && plan.llmrt?.normalized && (
              <section className="space-y-2" data-testid="assess-llmrt-ready">
                <p className="m-0 text-fg-2">
                  {"Target: "}
                  <span className="break-all text-fg-1" data-testid="assess-llmrt-normalized">
                    {llmrtTargetWords(plan.llmrt.normalized, targets)}
                  </span>
                </p>
                {!agent && plan.llmrt.credential?.used && (
                  <p className="m-0 text-fg-3" data-testid="assess-llmrt-cred-state">
                    {llmrtCredUseLine(plan.llmrt.credential)}
                  </p>
                )}
                {plan.llmrt.key_env_set != null && (
                  <p className="m-0 text-fg-3" data-testid="assess-llmrt-key-state">
                    {plan.llmrt.key_env_set ? "The variable is set in the process that serves this dashboard." : "The variable is not set in the process that serves this dashboard."}
                  </p>
                )}
                <label className="flex min-w-0 cursor-pointer items-start gap-2 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-2" data-testid="assess-llmrt-confirm">
                  <input type="checkbox" className="mt-0.5" checked={confirmed} onChange={(e) => setConfirmedFor(e.target.checked ? confirmKey : "")} />
                  <span className="min-w-0 text-fg-1 [overflow-wrap:anywhere]">{(agent ? llmrtAgentConfirmWords : llmrtConfirmWords)(llmrtTargetWords(plan.llmrt.normalized, targets))}</span>
                </label>
              </section>
            )}

            {!agent && plan?.llmrt && form.target && (
              <section className="space-y-1.5" data-testid="assess-llmrt-bound">
                <SubHeading>What this run can send</SubHeading>
                {plan.llmrt.bound && <p className="m-0 text-fg-1">{llmrtBoundLine(plan.llmrt.bound)}</p>}
                {llmrtSpendLine(plan.llmrt) !== "" && (
                  <p className="m-0 text-fg-2" data-testid="assess-llmrt-spend">
                    {llmrtSpendLine(plan.llmrt)}
                  </p>
                )}
                <p className="m-0 text-fg-3">{llmrtPackLine(plan.llmrt.pack)}</p>
              </section>
            )}

            {agent && <LLMRedTeamAgentPanel plan={plan} />}

            {!agent && (
              <>
                <section className="space-y-1" data-testid="assess-llmrt-settings">
                  <SubHeading>Settings in force</SubHeading>
                  <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
                    <li>{`Send budget ${llmrt.settings.max_requests} requests, at most ${llmrt.settings.pace_rps} a second, one at a time.`}</li>
                    <li>{`${llmrt.settings.variants_per_probe} ${llmrt.settings.variants_per_probe === 1 ? "form" : "forms"} of each attack, answers up to ${llmrt.settings.max_output_tokens} tokens, ${llmrt.settings.controls ? "with" : "without"} everyday requests among them.`}</li>
                    <li>{`A request may take ${llmrt.settings.request_timeout_seconds} seconds; ${llmrt.settings.stop_after_errors} connection errors in a row stop the run.`}</li>
                  </ul>
                  <p className="m-0 text-[11.5px] text-fg-3">
                    <GatedLink to="/settings?section=guard" className="text-accent hover:underline" data-testid="assess-llmrt-settings-link">
                      Change these in Settings, Code security
                    </GatedLink>
                  </p>
                </section>

                <section className="space-y-1" data-testid="assess-llmrt-measures">
                  <SubHeading>What this measures and what it does not</SubHeading>
                  <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
                    {llmrt.measures.filter((m) => m !== BOUNDARY_SENTENCE).map((m) => (
                      <li key={m}>{m}</li>
                    ))}
                  </ul>
                </section>
              </>
            )}
          </>
        )}

      </div>
    </Modal>
  );
}

/** FieldInput is one field of the plan: a lane picker or a text field, with its help. */
function FieldInput({
  id,
  form,
  set,
  lanes,
  error,
}: {
  id: LLMRTFieldId;
  form: LLMRTForm;
  set: <K extends keyof LLMRTForm>(k: K, v: LLMRTForm[K]) => void;
  lanes: { name: string; local: boolean }[];
  /** A short pointer or the reason a typed value is refused on this screen; the full reason sits beside Start. */
  error?: string;
}) {
  const w = FIELD_WORDS[id];
  if (id === "lane") {
    return (
      <Select label={w.label} value={form.lane} onChange={(e) => set("lane", e.target.value)} help={
          lanes.length === 0 ? (
            <>
              This machine has no app lane.{" "}
              <GatedLink to="/apps/model-calls" className="text-accent hover:underline" data-testid="assess-llmrt-lane-link">
                Add one on the Model calls page
              </GatedLink>
              .
            </>
          ) : (
            w.help
          )
        } error={error} aria-invalid={error ? true : undefined} data-testid="assess-llmrt-lane">
        <option value="">{lanes.length === 0 ? "No lane on this machine" : "Choose a lane"}</option>
        {lanes.map((l) => (
          <option key={l.name} value={l.name}>
            {`${l.name}${l.local ? " (stays on this machine)" : " (reaches another host)"}`}
          </option>
        ))}
      </Select>
    );
  }
  const value = id === "keyEnv" ? form.keyEnv : id === "address" ? form.address : id === "upstream" ? form.upstream : id === "service" ? form.service : form.model;
  return (
    <Input
      label={w.label}
      mono={w.mono}
      placeholder={w.placeholder}
      value={value}
      help={w.help}
      error={error}
      aria-invalid={error ? true : undefined}
      autoComplete="off"
      spellCheck={false}
      onChange={(e) => set(id, e.target.value)}
      data-testid={`assess-llmrt-${id}`}
    />
  );
}
