import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Send } from "lucide-react";
import { Button, Callout, Input, Modal, Pill, Select, Skeleton } from "@/components/primitives";
import { TitleWithHelp } from "@/components/HelpInd";
import { GatedLink } from "@/components/GatedLink";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { apiCache, useApi } from "@/lib/useApi";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { projectLabel, type SecurityProject } from "@/lib/codeSecurity";
import { ASSESS_LAUNCH_PATH, ASSESS_LIST_PATH, assessModeTone, assessRefusalCode, assessRefusalWords, type AssessKind, type AssessPlan, type AssessRun } from "@/lib/secAssess";
import { llmrtHeld, LLMRT_HELD_WORDS } from "@/lib/secAssessLLMRT";
import { fixKeyOf, fixRowOf } from "@/lib/secAssessFixes";
import {
  changeOpsWords,
  API_CHECK_WORDS,
  API_FORM_EMPTY,
  API_RECORD_HELP,
  API_TICK_WORDS,
  API_TOKENS_ONLY,
  API_WILL_WORDS,
  apiLaunchBody,
  apiPlanPath,
  type ApiForm,
  type ApiOpPlan,
  type ApiPlan,
} from "@/lib/secAssessApi";
import { AssessApiAccounts } from "./AssessApiAccounts";
import { AssessReasonFix, jumpTo, jumpToTestId, type FixButtons } from "./AssessReasonFix";
import { SubHeading } from "./modelParts";
import { useAssessFolderSkip, useAssessMissingFolders, useAssessStartProject } from "./useAssessStartProject";

// AssessApiTest is the plan of the API access test (lane A5 of the security gap
// closure plan): the project, one OpenAPI file in it, the app's address on this
// machine, the two test accounts and the optional admin, the tick for calls that
// change data, what each check would do as set up now, the limits in force, and
// the one confirmation that the app is the person's own. It decides nothing: GET
// .../plan runs the server's rules and this dialog shows the answer. Observer
// itself sends the requests, so there is no agent to choose and no terminal.
//
// This version takes tokens and keys only; the plan says so, and that login
// forms and GraphQL come next. A token is typed into the accounts part only; it
// never reaches the plan read, the launch body or this component's state beyond
// the field it is typed in.

/** How long typing must pause before the plan is read again. */
const READ_DELAY_MS = 350;

/** What the dialog says before a file and an address are given. */
const FILL_IN = "Choose the OpenAPI file and give the address of the app, such as http://127.0.0.1:8080.";

/** The sentence over the ownership tick, naming the address the run will send to. */
function ownerWords(base: string): string {
  return `The app at ${base} is mine, it is running on this machine, and I want superbased to send it these requests.`;
}

/** The number of operations a plan can be asked to show before it folds the rest behind its own count. */
const OPS_SHOWN = 200;

/** OpRows is the per-operation table: what each check would do as set up now, with a field for the record id where one is needed. */
function OpRows({ ops, form, set, buttons }: { ops: ApiOpPlan[]; form: ApiForm; set: (op: string, id: string) => void; buttons: FixButtons }) {
  return (
    <ul className="m-0 list-none space-y-2 p-0" data-testid="assess-api-ops">
      {ops.slice(0, OPS_SHOWN).map((op) => (
        <li key={op.id} className="space-y-1 rounded-2 border border-line px-2.5 py-1.5" data-testid="assess-api-op" data-op={op.id}>
          <div className="flex flex-wrap items-baseline gap-x-2">
            <span className="font-mono text-[11.5px] text-fg-1 break-all">{`${op.method} ${op.path}`}</span>
            {op.admin && <Pill variant="neutral" case="none">admin operation</Pill>}
            {!op.secured && <Pill variant="neutral" case="none">no login declared</Pill>}
            {!op.safe && <Pill variant="warn" case="none">changes data</Pill>}
          </div>
          {op.summary && <p className="m-0 text-[11.5px] text-fg-3">{op.summary}</p>}
          <ul className="m-0 list-disc space-y-0.5 pl-5 text-[11.5px] text-fg-2">
            {op.checks.map((c) => (
              <li key={c.check}>
                {`${API_CHECK_WORDS[c.check] ?? c.check}: ${c.words ?? API_WILL_WORDS[c.will] ?? c.will}`}
                {fixRowOf(fixKeyOf("api", c.will)) && (
                  <AssessReasonFix
                    fix={fixKeyOf("api", c.will)}
                    compact
                    buttons={{
                      ...buttons,
                      focus_record: { run: () => jumpTo(Array.from(document.querySelectorAll("li[data-op]")).find((n) => n.getAttribute("data-op") === op.id)?.querySelector('[data-testid="assess-api-record"]')) },
                    }}
                  />
                )}
              </li>
            ))}
          </ul>
          {op.record_param && (
            <Input
              label={`Id of a record of account b (${op.record_param})`}
              mono
              value={form.records[op.id] ?? op.record_id ?? ""}
              placeholder={op.record_example ?? ""}
              onChange={(e) => set(op.id, e.target.value)}
              autoComplete="off"
              data-testid="assess-api-record"
            />
          )}
        </li>
      ))}
    </ul>
  );
}

export function AssessApiTest({
  kind,
  projects,
  runs,
  onClose,
  readKey,
  missingFolders,
  onMissingFolder,
  initial,
  initialProject,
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
  /** The form to open with: "Run the test again" fills in the file, the address and the record ids of an earlier run. */
  initial?: ApiForm;
  /** The project to open on (the earlier run's), when it is still here. */
  initialProject?: string;
}) {
  const options = useMemo(() => projects.filter((p) => !!p.root_path), [projects]);
  const { missing, learn } = useAssessMissingFolders(missingFolders, onMissingFolder);
  const startProject = useAssessStartProject(options, runs, missing);
  const [picked, setPicked] = useState<string | null>(() => (initialProject && options.some((p) => p.project_root_hash === initialProject) ? initialProject : null));
  const project = options.find((p) => p.project_root_hash === picked) ?? startProject;

  const [form, setForm] = useState<ApiForm>(initial ?? API_FORM_EMPTY);
  const [applied, setApplied] = useState<ApiForm>(initial ?? API_FORM_EMPTY);
  const [confirmedFor, setConfirmedFor] = useState("");
  const [starting, setStarting] = useState(false);
  const [startErr, setStartErr] = useState("");
  const [startFix, setStartFix] = useState("");
  const dock = useOptionalLaunchDock();
  // A launch an agent asked for is held until a person approves it: nothing started, and starting again would hold another.
  const [held, setHeld] = useState(false);
  const nonce = useRef(Math.random().toString(36).slice(2, 10));
  const key = readKey ?? nonce.current;

  // The plan is read after typing pauses; a tick or a choice of file applies at once on the next pause too.
  useEffect(() => {
    const t = setTimeout(() => setApplied(form), READ_DELAY_MS);
    return () => clearTimeout(t);
  }, [form]);

  const path = project ? apiPlanPath(project.project_root_hash, applied, key) : null;
  const read = useApi<AssessPlan>(path);
  const plan = read.data ?? null;
  const api: ApiPlan | undefined = plan?.apitest;
  const skipping = useAssessFolderSkip({ auto: picked === null, chosen: project?.project_root_hash, answered: plan?.project, options, missing, learn });
  const reading = read.loading || read.isStale || read.isRefreshing || form !== applied || skipping;

  // What each reason's button does on this screen: jump to the field it names, read the plan again, close, or open a terminal.
  const fixButtons: FixButtons = {
    edit_file: { run: () => jumpToTestId("assess-api-file") },
    edit_base: { run: () => jumpToTestId("assess-api-base") },
    focus_tick: { run: () => jumpToTestId("assess-api-tick") },
    focus_accounts: { run: () => jumpToTestId("assess-api-accounts") },
    recheck: { run: read.reload },
    close: { run: onClose },
    ...(dock ? { new_terminal: { run: dock.openNewTerminal } } : {}),
  };

  const confirmKey = plan?.ok && api ? `${project?.project_root_hash ?? ""}|${api.file}|${api.base}|${api.tick ? "t" : "r"}` : "";
  const confirmed = confirmKey !== "" && confirmedFor === confirmKey;

  // The reason the button waits, said once and beside the button (a touch screen has no hover).
  const whyId = useId();
  let waiting: string | null = null;
  if (!project) waiting = "No project with a folder on this machine is known yet.";
  else if (!api) waiting = "Reading the plan";
  else if (!api.available) waiting = plan?.reason ?? "This dashboard cannot run an API access test.";
  else if (form.file === "" || form.base === "") waiting = FILL_IN;
  else if (reading) waiting = "Reading the plan";
  else if (!plan?.ok) waiting = plan?.reason || "The plan cannot start here.";
  else if (!confirmed) waiting = "Tick the confirmation to start.";
  const canStart = waiting === null && !starting && !held;

  async function start() {
    if (!plan || !api || !project) return;
    setStarting(true);
    setStartErr("");
    setStartFix("");
    try {
      const answer = await fetchJSON<unknown>(ASSESS_LAUNCH_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(apiLaunchBody(project.project_root_hash, plan.run_id, applied)),
      });
      if (llmrtHeld(answer)) {
        setHeld(true);
        return;
      }
      apiCache.invalidate(ASSESS_LIST_PATH);
      onClose();
    } catch (e) {
      setStartErr(assessRefusalWords(e) ?? apiReason(e));
      const key = fixKeyOf("api", assessRefusalCode(e));
      setStartFix(fixRowOf(key) ? key : "");
    } finally {
      setStarting(false);
    }
  }

  function set<K extends keyof ApiForm>(k: K, v: ApiForm[K]) {
    setForm((f) => ({ ...f, [k]: v }));
    setConfirmedFor("");
    setStartErr("");
    setHeld(false);
  }

  const startBtn = (
    <Button variant="primary" iconLeft={Send} loading={starting} disabled={!canStart} aria-describedby={waiting || held ? whyId : undefined} onClick={() => void start()} data-testid="assess-api-start">
      {held ? "Waiting for your confirmation" : "Start the test"}
    </Button>
  );

  return (
    <Modal
      open
      onClose={onClose}
      title={<TitleWithHelp text={kind.title} helpId="card.code_security_assess_apitest" />}
      subtitle={project ? `In ${projectLabel(project)}` : undefined}
      width={720}
      bodyClassName="px-5 py-4"
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {(startErr || held || waiting) && (
            <div id={whyId} className="m-0 min-w-0 flex-1 basis-48 space-y-0.5 text-left text-[11.5px]" data-testid="assess-api-reason">
              {startErr ? (
                <>
                  <p role="alert" className="m-0 text-danger" data-testid="assess-api-start-error">
                    {startErr}
                  </p>
                  {startFix && <AssessReasonFix fix={startFix} buttons={fixButtons} />}
                </>
              ) : held ? (
                <p className="m-0 text-fg-2" data-testid="assess-api-held">
                  {LLMRT_HELD_WORDS}{" "}
                  <GatedLink to="/terminals" className="text-accent hover:underline">
                    Open the Terminals page
                  </GatedLink>
                </p>
              ) : (
                <p className="m-0 text-fg-3">{waiting}</p>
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
      <div className="space-y-4 text-[12.5px]" data-testid="assess-api-plan">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <Pill variant={assessModeTone(kind)} case="none">
              {kind.mode}
            </Pill>
            <span className="text-fg-3">The test sends the requests itself, from this machine, to an app on this machine.</span>
          </div>
          <p className="m-0 text-fg-1">{kind.summary}</p>
          {kind.note && (
            <p className="m-0 text-fg-3" data-testid="assess-api-boundary">
              {kind.note}
            </p>
          )}
        </div>

        {options.length === 0 ? (
          <div data-testid="assess-no-project">
            <p className="m-0 text-fg-2">No project with a folder on this machine is known yet. Work in a project with an agent first, then come back.</p>
            <AssessReasonFix fix="ui_no_project" buttons={fixButtons} />
          </div>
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

        {api && !api.available && (
          <Callout tone="warn" title="This dashboard cannot run an API access test">
            {plan?.reason}
            <AssessReasonFix fix="api_apitest_unavailable" />
          </Callout>
        )}

        {api && api.available && project && (
          <>
            <section className="space-y-2" data-testid="assess-api-target">
              <SubHeading>The file and the app</SubHeading>
              <Input
                label="OpenAPI file in the project"
                mono
                value={form.file}
                placeholder="Path to the API description file"
                onChange={(e) => set("file", e.target.value)}
                autoComplete="off"
                error={!reading ? api.file_refusal?.words : undefined}
                help="OpenAPI 3.0 or 3.1, JSON or YAML, a path inside the project. This one file is all that is read."
                data-testid="assess-api-file"
              />
              {!reading && api.file_refusal && <AssessReasonFix fix={fixKeyOf("api", api.file_refusal.code)} buttons={fixButtons} />}
              {api.candidates.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-[11.5px] text-fg-3">Found in the project:</span>
                  {api.candidates.map((c) => (
                    <Button key={c} size="sm" variant="secondary" onClick={() => set("file", c)} data-testid="assess-api-candidate">
                      {c}
                    </Button>
                  ))}
                </div>
              )}
              <Input
                label="Base address of the app"
                mono
                value={form.base}
                placeholder="http://127.0.0.1:8080"
                onChange={(e) => set("base", e.target.value)}
                autoComplete="off"
                error={!reading ? api.base_refusal?.words : undefined}
                help="An address on this machine with a port: localhost, 127.0.0.1 or ::1. Nothing else is sent to."
                data-testid="assess-api-base"
              />
              {!reading && api.base_refusal && <AssessReasonFix fix={fixKeyOf("api", api.base_refusal.code)} buttons={fixButtons} />}
              {api.title && !api.file_refusal && (
                <p className="m-0 text-fg-3" data-testid="assess-api-spec">
                  {`${api.title}${api.version ? ` ${api.version}` : ""}: ${api.ops.length + (api.ops_over ?? 0)} operations${api.ops_over ? `, ${api.ops_over} past the first ${api.ops.length} are not read` : ""}.`}
                </p>
              )}
            </section>

            <AssessApiAccounts project={project.project_root_hash} rows={api.accounts} home={api.token_home} onChanged={read.reload} refusal={!reading ? api.accounts_refusal : undefined} buttons={fixButtons} />

            <section className="space-y-2" data-testid="assess-api-change">
              <label className="flex cursor-pointer items-start gap-2 text-fg-1">
                <input type="checkbox" className="mt-0.5" checked={form.tick} onChange={(e) => set("tick", e.target.checked)} data-testid="assess-api-tick" />
                <span>{API_TICK_WORDS}</span>
              </label>
              {api.change_ops > 0 && (
                <p className="m-0 text-[11.5px] text-fg-3">
                  {form.tick
                    ? `${changeOpsWords(api.change_ops)}; ${api.change_ops === 1 ? "it" : "they"} will be called.`
                    : `${changeOpsWords(api.change_ops)}; ${api.change_ops === 1 ? "it is" : "they are"} skipped, and the run says so.`}
                </p>
              )}
            </section>

            {api.ops.length > 0 && (
              <section className="space-y-1.5" data-testid="assess-api-checks-plan">
                <SubHeading>What each check will do</SubHeading>
                <p className="m-0 text-fg-3">{API_RECORD_HELP}</p>
                <details>
                  <summary className="cursor-pointer text-fg-2">{`${api.ops.length} operations, with the checks of each`}</summary>
                  <div className="mt-2">
                    <OpRows ops={api.ops} form={form} set={(op, id) => set("records", { ...form.records, [op]: id })} buttons={fixButtons} />
                  </div>
                </details>
              </section>
            )}

            {plan?.ok && (
              <section className="space-y-2" data-testid="assess-api-ready">
                <p className="m-0 text-fg-2" data-testid="assess-api-estimate">
                  {`At most ${api.estimate} requests will be sent, to ${api.base}. The limit is ${api.settings.max_requests} requests.`}
                </p>
                <label className="flex min-w-0 cursor-pointer items-start gap-2 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-2" data-testid="assess-api-confirm">
                  <input type="checkbox" className="mt-0.5" checked={confirmed} onChange={(e) => setConfirmedFor(e.target.checked ? confirmKey : "")} />
                  <span className="min-w-0 text-fg-1 [overflow-wrap:anywhere]">{ownerWords(api.base)}</span>
                </label>
              </section>
            )}

            <section className="space-y-1" data-testid="assess-api-settings">
              <SubHeading>Settings in force</SubHeading>
              <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
                <li>{`At most ${api.settings.max_requests} requests in a run, one at a time.`}</li>
                <li>{`A request may take ${api.settings.timeout_seconds} seconds; an answer is read up to ${api.settings.max_body_kib} KiB.`}</li>
              </ul>
              <p className="m-0 text-[11.5px] text-fg-3">
                <GatedLink to="/settings?section=guard" className="text-accent hover:underline">
                  Change these in Settings, Code security
                </GatedLink>
              </p>
            </section>

            <section className="space-y-1" data-testid="assess-api-measures">
              <SubHeading>What this measures and what it does not</SubHeading>
              <ul className="m-0 list-disc space-y-0.5 pl-5 text-fg-2">
                {api.measures
                  .filter((m) => m !== (api.notice || API_TOKENS_ONLY))
                  .map((m) => (
                    <li key={m}>{m}</li>
                  ))}
              </ul>
              <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-api-tokens-only">
                {api.notice || API_TOKENS_ONLY}
              </p>
            </section>
          </>
        )}
      </div>
    </Modal>
  );
}
