import { useEffect, useState } from "react";
import { Button, Card, ConfirmButton, InlineLoading, Pill, Select } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { ApiError } from "@/lib/api";
import { fmtInt, fmtRelative } from "@/lib/format";
import { dastErrorText } from "./DastCard";
import { FixActions } from "@/components/security/FixActions";
import { JudgeModelForm } from "@/components/security/InlineFixes";

// TriageCard is the Findings tab's sorting card (lane S4, plan
// docs/plans/security-gap-closure-plan-2026-12-15.md section 3 S4): the
// configured judge model sorts one project's open findings into likely
// real, cannot tell and likely false, each with a line and a reason. It has
// its own accept, because a run sends code to the model: the card shows the
// model, where the code goes and exactly what one question would send
// before anything is sent. The order is advisory: nothing is closed, hidden
// or downgraded, and the findings that were not sorted are always listed
// with why. The card shows only while security.feedback is selected (the
// route answers 404 otherwise). Every POST carries the confirm token the GET
// minted; the routes are owner-local and guard rule R-165 denies an agent
// the prefix.
//
// Working surface: calm register, zero delight elements.

/** The sorting route (GET state, preview and last run; POST .../accept, .../revoke, .../run). */
export const TRIAGE_ROUTE = "/api/security/triage";

export type TriageItem = {
  finding_id: string;
  rule_id: string;
  message?: string;
  category: string;
  severity: string;
  path: string;
  line: number;
};

export type TriageAnswer = { verdict: "likely_real" | "likely_false" | "cannot_tell"; line?: number; reason?: string; note?: string };

export type TriageResult = TriageItem & { sent: boolean; why?: string; answer?: TriageAnswer; start?: number; end?: number };

export type TriageRun = {
  project_root_hash: string;
  model: string;
  endpoint: string;
  hosting: string;
  started_at: string;
  finished_at?: string;
  state: "running" | "done" | "failed" | "stopped";
  done: number;
  total: number;
  error?: string;
  /** stop_cause and note say why a stopped run stopped, in plain words. */
  stop_cause?: "by_you" | "turned_off";
  note?: string;
  counts: { likely_real: number; cannot_tell: number; likely_false: number; not_sorted: number };
  sorted: TriageResult[] | null;
  not_sorted: TriageResult[] | null;
};

export type TriagePreview = {
  findings: number;
  to_send: number;
  blocked?: string;
  not_sent: TriageResult[] | null;
  example?: { finding_id: string; rule_id: string; path: string; line: number; prompt: string };
};

export type TriageState = {
  selected: boolean;
  /** The judge client is not part of this build: nothing can be sorted. */
  not_built?: boolean;
  model?: string;
  endpoint?: string;
  hosting?: string;
  accepted: boolean;
  accepted_at?: string;
  accepted_on?: string;
  accept_text?: string;
  needed_real: number;
  labelled_real: number;
  default_on: boolean;
  running?: TriageRun;
};

export type TriageResponse = {
  state: TriageState;
  confirm_token: string;
  project?: { project_root_hash: string; name: string; preview?: TriagePreview; preview_error?: string; last?: TriageRun };
};

export type TriageProject = { project_root_hash: string; label?: string };

/** triageProjectFor is a read's project part only when it answers for the
 *  chosen project. useApi keeps the previous project's answer on screen
 *  while the newly chosen one is read, and after that read fails; its
 *  preview, example prompt and count must never show under another project,
 *  since this card is where a person agrees to send code. */
export function triageProjectFor(data: TriageResponse | null, chosen: string, isStale: boolean): TriageResponse["project"] {
  const p = data?.project;
  return !isStale && p && p.project_root_hash === chosen ? p : undefined;
}

/** triageReadError is a failed project read in plain words. */
export function triageReadError(e: Error): string {
  if (!(e instanceof ApiError)) return e.message || "The read failed.";
  if (/"unknown_project"/.test(e.body)) return "This dashboard no longer knows this project: scan it again, or choose another.";
  return dastErrorText(e.status, e.body);
}

/** verdictWords names a verdict. */
export function verdictWords(v: TriageAnswer["verdict"]): string {
  if (v === "likely_real") return "Likely real";
  if (v === "likely_false") return "Likely false";
  return "Cannot tell";
}

function verdictPill(v: TriageAnswer["verdict"]) {
  if (v === "likely_real") return <Pill variant="danger">{verdictWords(v)}</Pill>;
  if (v === "likely_false") return <Pill variant="neutral">{verdictWords(v)}</Pill>;
  return <Pill variant="warn">{verdictWords(v)}</Pill>;
}

/** hostingWords says where the code goes. */
function hostingWords(h?: string): string {
  if (h === "local") return "a model on this machine";
  if (h === "aggregator") return "a model routing service on the internet";
  if (h === "provider") return "a model provider on the internet";
  return "a server that is not on this machine";
}

async function postTriage(path: string, body: unknown): Promise<void> {
  const res0 = await fetch(TRIAGE_ROUTE);
  const text0 = await res0.text();
  if (!res0.ok) throw new Error(dastErrorText(res0.status, text0));
  const token = (JSON.parse(text0) as TriageResponse).confirm_token ?? "";
  const res = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json", "X-Observer-Confirm": token },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(dastErrorText(res.status, await res.text()));
}

/** TriageCard is the card; loading says the projects are not read yet. */
export function TriageCard({ projects, loading = false }: { projects: TriageProject[]; loading?: boolean }) {
  const [project, setProject] = useState("");
  const chosen = project || projects[0]?.project_root_hash || "";
  const api = useApi<TriageResponse>(TRIAGE_ROUTE, chosen ? { project: chosen } : undefined, [chosen]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const running = api.data?.state?.running;
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => api.reload(), 2000);
    return () => clearInterval(t);
  }, [running, api]);
  const data = api.data;
  if (!data?.state?.selected) {
    // Off on this machine: say so and link the switch, never hide the card.
    const off = data?.state ? true : /not_selected/.test(String(api.error ?? ""));
    if (!off) return null;
    return (
      <Card title="Sort findings with a model" sub="Likely real first, then cannot tell, then likely false, each with a reason. An order only: nothing is closed or hidden.">
        <div className="text-[12.5px]" data-testid="triage-off">
          <FixActions family="triage" code="not_selected" />
        </div>
      </Card>
    );
  }

  async function act(path: string, body: unknown) {
    setBusy(true);
    setErr(null);
    try {
      await postTriage(path, body);
      api.reload();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  // The project part shows only once it answers for the chosen project;
  // until then the card says it is reading, or why the read failed.
  const proj = triageProjectFor(data, chosen, api.isStale);
  const projectError = chosen && !proj && api.error ? triageReadError(api.error) : null;
  const projectLoading = !!chosen && !proj && !projectError && (api.isStale || api.isRefreshing);

  return (
    <TriageCardView
      state={data.state}
      projects={projects}
      loading={loading}
      project={chosen}
      onProject={(h) => {
        setProject(h);
        setErr(null);
      }}
      preview={proj?.preview}
      previewError={proj?.preview_error}
      last={proj?.last}
      projectLoading={projectLoading}
      projectError={projectError}
      onRetry={api.reload}
      busy={busy}
      error={err}
      onAccept={() => act(`${TRIAGE_ROUTE}/accept`, {})}
      onRevoke={() => act(`${TRIAGE_ROUTE}/revoke`, {})}
      onRun={() => act(`${TRIAGE_ROUTE}/run`, { project: chosen })}
      onStop={() => act(`${TRIAGE_ROUTE}/stop`, {})}
      onConfigured={api.reload}
    />
  );
}

function ResultRow({ r }: { r: TriageResult }) {
  return (
    <li className="space-y-0.5 border-b border-line-2 py-1.5 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2">
        {r.answer && verdictPill(r.answer.verdict)}
        <span className="font-mono text-[11.5px]">{r.rule_id}</span>
        <span className="font-mono text-[11.5px] text-fg-3">{`${r.path}:${r.line}`}</span>
        <Pill variant="neutral">{r.severity}</Pill>
      </div>
      {r.answer?.reason && (
        <p className="m-0 text-fg-2">
          {r.answer.reason}
          {r.answer.line ? <span className="text-fg-3">{` (line ${r.answer.line})`}</span> : null}
        </p>
      )}
      {r.answer?.note && <p className="m-0 text-fg-3">{r.answer.note}</p>}
      {r.why && <p className="m-0 text-fg-3">{r.why}</p>}
    </li>
  );
}

/** TriageCardView is the card's markup, pure in its props. */
export function TriageCardView({
  state,
  projects,
  loading = false,
  project,
  onProject,
  preview,
  previewError,
  last,
  projectLoading = false,
  projectError,
  onRetry,
  busy,
  error,
  onAccept,
  onRevoke,
  onRun,
  onStop,
  onConfigured,
}: {
  state: TriageState;
  projects: TriageProject[];
  loading?: boolean;
  project: string;
  onProject: (hash: string) => void;
  preview?: TriagePreview;
  previewError?: string;
  last?: TriageRun;
  /** The chosen project's part is being read (nothing of it shows yet). */
  projectLoading?: boolean;
  /** The chosen project's part could not be read. */
  projectError?: string | null;
  /** Reads the chosen project's part again. */
  onRetry?: () => void;
  busy: boolean;
  error: string | null;
  onAccept: () => void;
  onRevoke: () => void;
  onRun: () => void;
  onStop: () => void;
  /** A model was chosen or changed in place: read the state again. */
  onConfigured?: () => void;
}) {
  const running = state.running;
  const runningHere = running && running.project_root_hash === project;
  const notSent = preview?.not_sent ?? [];
  return (
    <Card title="Sort findings with a model" sub="Likely real first, then cannot tell, then likely false, each with a reason. An order only: nothing is closed or hidden.">
      <div className="space-y-3 text-[12.5px]" data-testid="triage-card">
        <p className="m-0 text-fg-3" data-testid="triage-gate">
          {state.default_on
            ? `On by default: ${fmtInt(state.labelled_real)} labelled real findings reach the ${fmtInt(state.needed_real)} needed.`
            : `Off by default until ${fmtInt(state.needed_real)} real findings are labelled (${fmtInt(state.labelled_real)} today), the number that shows the sorting is wrong at most 5% of the time. Results from deliberately vulnerable training apps are reported separately and never counted.`}
        </p>
        {state.not_built ? (
          <p className="m-0 text-fg-2" data-testid="triage-not-built">
            <FixActions family="triage" code="not_built" />
          </p>
        ) : !state.model ? (
          <div className="space-y-1 text-fg-2" data-testid="triage-no-model">
            <FixActions family="triage" code="no_model" onFixed={onConfigured} />
          </div>
        ) : !state.accepted ? (
          <div className="space-y-2" data-testid="triage-accept">
            <p className="m-0 whitespace-pre-line rounded-2 border border-line-2 bg-bg-2 p-3 text-fg-2">{state.accept_text}</p>
            <ConfirmButton
              variant="primary"
              onConfirm={onAccept}
              disabled={busy}
              loading={busy}
              confirmLabel="Turn on?"
              armedNote="Records that you read this text for this model and address; code is sent only when you start a run."
            >
              Turn on sorting for {state.model}
            </ConfirmButton>
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-2" data-testid="triage-on">
            <span className="text-fg-2">
              {`On for ${state.model} at ${state.endpoint} (${hostingWords(state.hosting)})`}
              {state.accepted_at ? `, since ${fmtRelative(state.accepted_at)}` : ""}.
            </span>
            <ConfirmButton
              variant="ghost"
              onConfirm={onRevoke}
              disabled={busy}
              confirmLabel="Turn off?"
              armedNote={running ? "Also stops the run in progress; its answers so far are kept." : undefined}
            >
              Turn off
            </ConfirmButton>
          </div>
        )}
        {state.model && !state.not_built && (
          <details data-testid="triage-change-model">
            <summary className="cursor-pointer text-accent">Change the model</summary>
            <div className="mt-2">
              <JudgeModelForm onDone={onConfigured} />
              <p className="m-0 mt-1 text-[11px] text-fg-3">A new model or address needs its own Turn on: the accept is for one model at one address.</p>
            </div>
          </details>
        )}
        {state.model &&
          (projects.length === 0 && loading ? (
            <InlineLoading label="Loading projects" />
          ) : projects.length === 0 ? (
            <p className="m-0 text-fg-3">No projects yet: scan a folder (Scan, at the top of this page), or start an AI tool session in one.</p>
          ) : (
            <>
              <Select
                label="Project"
                value={project}
                onChange={(e) => onProject(e.target.value)}
                options={projects.map((p) => ({ value: p.project_root_hash, label: p.label ?? `Unknown project (${p.project_root_hash.slice(0, 8)})` }))}
              />
              {projectLoading && <InlineLoading label="Reading what a run would send" />}
              {projectError && (
                <div className="flex flex-wrap items-center gap-2" data-testid="triage-project-error">
                  <span className="text-danger">{`Could not read this project: ${projectError}`}</span>
                  {onRetry && (
                    <Button size="sm" variant="secondary" onClick={onRetry}>
                      Try again
                    </Button>
                  )}
                </div>
              )}
              {previewError && <p className="m-0 text-danger">{previewError}</p>}
              {preview && (
                <div className="space-y-2" data-testid="triage-preview">
                  <div className="text-fg-2">What a run would send</div>
                  {preview.blocked && (
                    <div className="space-y-1">
                      <p className="m-0 text-warn">{preview.blocked}</p>
                      <FixActions family="triage" code="blocked" showWords={false} localOnly onFixed={onConfigured} />
                    </div>
                  )}
                  <p className="m-0 text-fg-2">
                    {`${fmtInt(preview.to_send)} of ${fmtInt(preview.findings)} open ${preview.findings === 1 ? "finding" : "findings"} would be sent, one question each; ${fmtInt(notSent.length)} would not (listed below with why).`}
                  </p>
                  {preview.example && (
                    <details>
                      <summary className="cursor-pointer text-accent">{`Exactly what the question for ${preview.example.rule_id} at ${preview.example.path}:${preview.example.line} sends`}</summary>
                      <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap rounded-2 border border-line-2 bg-bg-2 p-2 font-mono text-[11px]" data-testid="triage-example">
                        {preview.example.prompt}
                      </pre>
                    </details>
                  )}
                  {notSent.length > 0 && (
                    <details>
                      <summary className="cursor-pointer text-fg-2">{`Would not be sent (${fmtInt(notSent.length)})`}</summary>
                      <ul className="m-0 mt-1 list-none p-0">
                        {notSent.map((r) => (
                          <ResultRow key={r.finding_id} r={r} />
                        ))}
                      </ul>
                    </details>
                  )}
                </div>
              )}
              {runningHere ? (
                <div className="flex flex-wrap items-center gap-2" data-testid="triage-running">
                  <span className="text-fg-2">{`Sorting: ${fmtInt(running.done)} of ${fmtInt(running.total)} done.`}</span>
                  <Button size="sm" variant="danger-outline" disabled={busy} onClick={onStop} data-testid="triage-stop">
                    Stop
                  </Button>
                </div>
              ) : (
                <ConfirmButton
                  variant="primary"
                  onConfirm={onRun}
                  disabled={busy || !state.accepted || !project || !!running || !preview || preview.to_send === 0}
                  confirmLabel="Send and sort?"
                  armedNote={`Sends ${fmtInt(preview?.to_send ?? 0)} questions to ${state.model}, one at a time.`}
                >
                  Sort this project
                </ConfirmButton>
              )}
              {running && !runningHere && (
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-fg-3">Another project is being sorted; one run at a time.</span>
                  <Button size="sm" variant="danger-outline" disabled={busy} onClick={onStop}>
                    Stop that run
                  </Button>
                </div>
              )}
            </>
          ))}
        {last && !runningHere && (
          <div className="space-y-2" data-testid="triage-last">
            <p className="m-0 text-fg-2">
              {`Last run ${fmtRelative(last.finished_at || last.started_at)} with ${last.model}: ${fmtInt(last.counts.likely_real)} likely real, ${fmtInt(last.counts.cannot_tell)} cannot tell, ${fmtInt(last.counts.likely_false)} likely false, ${fmtInt(last.counts.not_sorted)} not sorted.`}
              {last.state === "failed" && last.error ? ` It stopped early: ${last.error}` : ""}
              {last.state === "stopped" && last.note ? ` ${last.note}` : ""}
            </p>
            {(last.sorted ?? []).length > 0 && (
              <ul className="m-0 list-none p-0" data-testid="triage-sorted">
                {(last.sorted ?? []).map((r) => (
                  <ResultRow key={r.finding_id} r={r} />
                ))}
              </ul>
            )}
            {(last.not_sorted ?? []).length > 0 && (
              <div data-testid="triage-not-sorted">
                <div className="text-fg-2">{`Not sorted (${fmtInt((last.not_sorted ?? []).length)})`}</div>
                <ul className="m-0 list-none p-0">
                  {(last.not_sorted ?? []).map((r) => (
                    <ResultRow key={r.finding_id} r={r} />
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
        <p className="m-0 text-fg-3">The order is advisory: it never closes, hides or downgrades a finding. An agent cannot turn it on or start a run.</p>
        {error && <p className="m-0 text-danger">{error}</p>}
      </div>
    </Card>
  );
}
