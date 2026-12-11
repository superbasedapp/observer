import { useEffect, useMemo, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import {
  Button,
  Callout,
  ChartShell,
  EmptyState,
  EntityMultiPicker,
  ErrorState,
  HostMark,
  Input,
  InlineLoading,
  Pill,
  SegmentedControl,
  SinglePicker,
  Toggle,
} from "@/components/primitives";
import { judgeHostingLabel } from "@shared/lib/obsVocab";
import { keepSelected, uniqueSorted } from "@/lib/pickerOptions";
import { useModelOptions } from "@/lib/usePickerSources";
import { TEMPLATE_CATALOG } from "./templates-catalog";
import { useApi } from "@/lib/useApi";
import { ConfigSaveCancelled, saveConfigSection } from "@/lib/configSectionSave";
import { pushToast } from "@/components/Toast";
import { markRestartPending } from "@/lib/restartPending";
import { useDaemonRestart } from "@/lib/useDaemonRestart";
import { RestartOverlay } from "@/components/RestartOverlay";
import { AdmissionOffNote, restartErrorText } from "./AdmissionOff";
import { JudgeInEffect } from "./JudgeInEffect";
import { AdmissionChecksCard } from "./AdmissionChecksCard";
import {
  type AdmissionCriterion,
  type AdmissionHeuristics,
  type AdmissionPolicy,
  type AdmissionPolicyGet,
  type AdmissionSelector,
  type BudgetConfig,
  type ConfigResponse,
  type CriterionFailMode,
  type CriterionType,
  type Decision,
  type DetectorAction,
  type JudgeConfig,
  type LintIssue,
  type NodeOutputPolicy,
  type OutputCriterion,
  type OutputCriterionType,
  type OutputHold,
  type OutputTarget,
  type Severity,
  CRITERION_FAIL_MODES,
  DETECTOR_ACTIONS,
  OUTPUT_CRITERION_TYPES,
  OUTPUT_HOLDS,
  OUTPUT_TARGETS,
  OUTPUT_TYPE_NEEDS,
  PII_CATEGORIES,
  SECRET_TYPES,
  applyAdmissionPolicy,
  isDetector,
  isJudged,
  judgeHosting,
  newCriterionId,
  newOutputCriterionId,
  outputPolicyNotes,
  policyErrorText,
  policyStatusText,
} from "./types";
import {
  CRITERION_FAIL_MODE_LABEL,
  DETECTOR_ACTION_LABEL,
  HEURISTICS_LABEL,
  OUTPUT_CRITERION_TYPE_LABEL,
  OUTPUT_HOLD_GUARANTEE,
  OUTPUT_HOLD_LABEL,
  OUTPUT_TARGET_LABEL,
  PII_CATEGORY_LABEL,
  wordsFor,
} from "./vocab";
import { IssueList, Labeled, NumberInput, Select, TextArea, TextInput, splitLines } from "./ui";

// Guardrails tab - the admission (input-guardrail) authoring surface. It edits
// three things with TWO distinct apply semantics, kept visually separate
// because the backend applies them by different paths:
//
//   • The POLICY (mode/strict/scope/secret-remote-judge, the deterministic
//     pre-filter, and the criterion table) is hot-swappable: "Apply" POSTs it
//     live AND saved (UI review U-27: a live-only apply was silently lost on
//     the next restart), on the front door and the proxy check at once.
//   • The JUDGE binding and the per-user BUDGET are read at daemon start and
//     are NOT hot-swappable, so they have "Save and restart": a config-section
//     PUT, then the daemon restart with its usual confirm (U-29: the button
//     used to only save). A declined restart leaves the restart-pending
//     banner.

const CRITERION_TYPES: { value: CriterionType; label: string; hint: string }[] = [
  { value: "valid_use_case", label: "Valid use case", hint: "LLM-judged - allow only requests that fit the app's purpose (needs a definition)." },
  { value: "denied_topics", label: "Denied topics", hint: "Deterministic - match whole words from a topic list (end a topic with * to match words that start with it)." },
  { value: "jailbreak", label: "Jailbreak", hint: "Deterministic - detect prompt-injection / jailbreak attempts." },
  { value: "custom", label: "Custom (judged)", hint: "LLM-judged against a free-form definition you write." },
  { value: "pii", label: "Personal data", hint: "Deterministic - match personal data by category (none chosen = every category except medical record numbers and dates of service, which match only when chosen)." },
  { value: "secrets", label: "Secrets", hint: "Deterministic - match credentials by detector (none chosen = every detector)." },
];
const DECISIONS: Decision[] = ["allow", "flag", "ask", "deny"];
const SEVERITIES: Severity[] = ["info", "warn", "high", "critical"];

export function GuardrailsTab({ onApplied, admissionOff }: { onApplied?: () => void; admissionOff?: boolean }) {
  // With admission checks off the policy route answers 404: offer to turn
  // them on instead (U-13). The judge and budget are config and stay.
  const policyApi = useApi<AdmissionPolicyGet>(admissionOff ? null : "/api/obs/admission/policy");
  const configApi = useApi<ConfigResponse>("/api/config");
  const { restarting, error: restartError, restart } = useDaemonRestart();

  if (restarting) {
    return (
      <RestartOverlay
        title="Restarting the daemon…"
        body="Applying your changes and reconnecting. This page reloads automatically when the new process is up."
      />
    );
  }
  // saveAndRestart saves one config section, marks it pending, then asks to
  // restart (U-29). The pending banner stays if the restart is declined.
  async function saveAndRestart(what: string, body: unknown): Promise<boolean> {
    try {
      const res = await saveConfigSection("observability", body);
      if (!res.saved) {
        pushToast(`${what} was not saved. Try again.`, "danger");
        return false;
      }
      configApi.reload();
      if (!res.restart_required) {
        pushToast(`${what} saved.`, "success");
        return true;
      }
      markRestartPending("observability", res.restart_required_keys);
      await restart({ title: `Restart the daemon to apply the ${what.toLowerCase()}?`, lead: `The ${what.toLowerCase()} is saved and applies when the daemon starts again.` });
      return true;
    } catch (e) {
      if (e instanceof ConfigSaveCancelled) return false;
      pushToast(`${what} not saved. ${policyErrorText(e)}`, "danger");
      return false;
    }
  }

  return (
    <div className="space-y-4">
      {admissionOff ? <AdmissionOffNote what="edit the admission policy" /> : <PolicyEditor policyApi={policyApi} onApplied={onApplied} />}
      {restartError && (
        <Callout tone="warn" title="The daemon did not restart">
          {restartErrorText(restartError)}
        </Callout>
      )}
      <JudgeInEffect />
      <AdmissionChecksCard />
      <JudgeEditor configApi={configApi} saveAndRestart={saveAndRestart} />
      <BudgetEditor configApi={configApi} saveAndRestart={saveAndRestart} />
    </div>
  );
}

// SaveAndRestart is GuardrailsTab's save-then-restart flow for a config-read
// editor; it resolves whether the section was saved.
type SaveAndRestart = (what: string, body: unknown) => Promise<boolean>;

// ---------------- Policy (criteria + prefilter + mode) ----------------

function PolicyEditor({
  policyApi,
  onApplied,
}: {
  policyApi: ReturnType<typeof useApi<AdmissionPolicyGet>>;
  onApplied?: () => void;
}) {
  const [draft, setDraft] = useState<AdmissionPolicy | null>(null);
  const [busy, setBusy] = useState(false);
  const [issues, setIssues] = useState<LintIssue[]>([]);
  const [err, setErr] = useState("");

  // Hydrate the draft once the live policy loads. A structuredClone keeps the
  // edits local until the operator applies - a reload won't clobber in-progress
  // work unless it changes the loaded reference. The backend marshals empty
  // string slices as JSON null (regexpSources returns nil, criterion.Topics is
  // nil for non-topic types), so coerce every list to [] here - the form binds
  // to `.join`/`.map` and a null would crash the render.
  useEffect(() => {
    if (!policyApi.data) return;
    const p = structuredClone(policyApi.data.policy);
    p.prefilter = p.prefilter ?? { allow: [], deny: [], max_message_bytes: 0 };
    p.prefilter.allow = p.prefilter.allow ?? [];
    p.prefilter.deny = p.prefilter.deny ?? [];
    p.criteria = (p.criteria ?? []).map((c) => ({ ...c, topics: c.topics ?? [] }));
    if (p.output) p.output = { ...p.output, criteria: p.output.criteria ?? [] };
    setDraft(p);
  }, [policyApi.data]);

  const inputIssues = useMemo(() => issues.filter((i) => i.policy !== "output"), [issues]);
  const outputIssues = useMemo(() => issues.filter((i) => i.policy === "output"), [issues]);
  const globalIssues = useMemo(() => inputIssues.filter((i) => !i.criterion_id), [inputIssues]);

  if (policyApi.loading && !draft) return <ChartShell title="Admission policy"><InlineLoading label="Loading admission policy" /></ChartShell>;
  if (!draft) {
    return (
      <ChartShell title="Admission policy">
        <ErrorState title="Couldn't load the admission policy" error={policyApi.error ?? "No policy came back."} onRetry={policyApi.reload} />
      </ChartShell>
    );
  }

  const patch = (p: Partial<AdmissionPolicy>) => setDraft({ ...draft, ...p });
  const patchCriterion = (idx: number, c: Partial<AdmissionCriterion>) => {
    const criteria = draft.criteria.map((x, i) => (i === idx ? { ...x, ...c } : x));
    setDraft({ ...draft, criteria });
  };
  const addCriterion = () =>
    setDraft({
      ...draft,
      criteria: [
        ...draft.criteria,
        { id: newCriterionId(draft.criteria), type: "denied_topics", name: "", definition: "", topics: [], decision: "deny", severity: "warn" },
      ],
    });
  const removeCriterion = (idx: number) => setDraft({ ...draft, criteria: draft.criteria.filter((_, i) => i !== idx) });

  // submit applies the draft live and saves it (applyAdmissionPolicy, U-27).
  async function submit() {
    if (!draft) return;
    setBusy(true);
    setErr("");
    setIssues([]);
    try {
      const { status, data } = await applyAdmissionPolicy(draft);
      setIssues(data.issues ?? []);
      if (status === 409) {
        setErr(policyStatusText(409));
        return;
      }
      if (status === 422 || !data.applied) {
        setErr(data.error || "Fix the issues below, then apply again.");
        pushToast("Policy not applied. See the issues.", "danger");
        return;
      }
      if (!data.persisted) {
        // The live policy reads as unsaved on Policies until a save works.
        pushToast("Applied, but not saved: a daemon restart drops this policy.", "warn");
      } else {
        pushToast("Policy applied and saved.", "success");
      }
      policyApi.reload();
      onApplied?.();
    } catch (e) {
      setErr(policyErrorText(e));
      pushToast("Policy not applied.", "danger");
    } finally {
      setBusy(false);
    }
  }

  return (
    <ChartShell
      title="Admission policy"
      sub="The criteria, their mode and the deterministic pre-filter. Apply changes your app's front door and the proxy check now, and saves the policy."
    >
      {/* Policy-level controls */}
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <Labeled label="Mode">
          <SegmentedControl<AdmissionPolicy["mode"]>
            options={[
              { value: "off", label: "Off" },
              { value: "observe", label: "Observe" },
              { value: "enforce", label: "Enforce" },
            ]}
            value={draft.mode}
            onChange={(mode) => patch({ mode })}
          />
        </Labeled>
        <Labeled label="Scope">
          <SegmentedControl<AdmissionPolicy["scope"]>
            options={[
              { value: "last_user", label: "Last user message" },
              { value: "conversation", label: "Conversation" },
            ]}
            value={draft.scope}
            onChange={(scope) => patch({ scope })}
          />
        </Labeled>
        <Toggle on={draft.strict} onChange={(strict) => patch({ strict })} label="Block when the judge fails" />
        <Labeled label="Secret with a remote judge">
          <Select
            value={draft.secret_remote_judge}
            onChange={(v) => patch({ secret_remote_judge: v as AdmissionPolicy["secret_remote_judge"] })}
            options={[
              { value: "", label: "Scrub and send" },
              { value: "allow", label: "Allow" },
              { value: "flag", label: "Flag" },
              { value: "ask", label: "Ask" },
              { value: "deny", label: "Deny on this machine" },
            ]}
          />
        </Labeled>
      </div>

      {draft.mode === "enforce" && (
        <Callout tone="warn" title="Enforce blocks end-user requests" className="mt-3">
          Check that the observe-only verdicts on Activity looked right first.
        </Callout>
      )}

      {/* Detection (AI gateway wave 1, L-209 ruling 5) */}
      <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-3">
        <Labeled label="Jailbreak heuristics">
          <Select
            value={draft.heuristics ?? ""}
            onChange={(v) => patch({ heuristics: (v || undefined) as AdmissionHeuristics | undefined })}
            options={["", "v2"].map((h) => ({ value: h, label: wordsFor(HEURISTICS_LABEL, h) }))}
            ariaLabel="Jailbreak heuristics"
          />
        </Labeled>
        <Toggle on={!!draft.normalize} onChange={(on) => patch({ normalize: on || undefined })} label="Normalize text before checking" />
        <Toggle on={!!draft.scan_tool_results} onChange={(on) => patch({ scan_tool_results: on || undefined })} label="Also check tool results" />
      </div>
      <SelectorFields value={draft.applies_to} onChange={(applies_to) => patch({ applies_to })} />

      {/* Criteria */}
      <div className="mt-5 flex items-center justify-between">
        <h4 className="text-[12px] font-semibold text-fg-1">Criteria ({draft.criteria.length})</h4>
        <Button size="sm" iconLeft={Plus} onClick={addCriterion}>Add criterion</Button>
      </div>
      <div className="mt-2 space-y-3">
        {draft.criteria.length === 0 && (
          <EmptyState
            variant="inline"
            title="No criteria"
            body="The policy allows every request. Add a criterion, or apply a template."
          />
        )}
        {draft.criteria.map((c, idx) => (
          <CriterionRow
            key={idx}
            c={c}
            issues={inputIssues.filter((i) => i.criterion_id === c.id)}
            onChange={(patch) => patchCriterion(idx, patch)}
            onRemove={() => removeCriterion(idx)}
          />
        ))}
      </div>

      {/* Prefilter */}
      <div className="mt-5">
        <h4 className="mb-2 text-[12px] font-semibold text-fg-1">Deterministic pre-filter</h4>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <Labeled label="Allow patterns (regex, one per line)" stacked>
            <TextArea
              value={draft.prefilter.allow.join("\n")}
              onChange={(v) => patch({ prefilter: { ...draft.prefilter, allow: splitLines(v) } })}
              rows={3}
              placeholder="^/health$"
            />
          </Labeled>
          <Labeled label="Deny patterns (regex, one per line)" stacked>
            <TextArea
              value={draft.prefilter.deny.join("\n")}
              onChange={(v) => patch({ prefilter: { ...draft.prefilter, deny: splitLines(v) } })}
              rows={3}
              placeholder="(?i)ignore previous instructions"
            />
          </Labeled>
        </div>
        <Labeled label="Longest message in bytes (0 for no limit)" className="mt-3">
          <NumberInput className="w-32" min={0} value={draft.prefilter.max_message_bytes} onChange={(n) => patch({ prefilter: { ...draft.prefilter, max_message_bytes: n } })} />
        </Labeled>
      </div>

      {globalIssues.length > 0 && <IssueList issues={globalIssues} />}

      {draft.output && (
        <OutputPolicyEditor value={draft.output} issues={outputIssues} onChange={(output) => patch({ output })} />
      )}

      {err && <Callout tone="danger" title="Policy not applied" className="mt-3">{err}</Callout>}

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="primary" disabled={busy} loading={busy} onClick={() => void submit()}>
          {busy ? "Applying" : "Apply"}
        </Button>
      </div>
    </ChartShell>
  );
}

export function CriterionRow({
  c,
  issues,
  onChange,
  onRemove,
}: {
  c: AdmissionCriterion;
  issues: LintIssue[];
  onChange: (patch: Partial<AdmissionCriterion>) => void;
  onRemove: () => void;
}) {
  const judged = isJudged(c.type);
  return (
    <div className="rounded-2 border border-line-2 bg-bg-3/40 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={c.type}
          onChange={(v) => onChange({ type: v as CriterionType })}
          options={CRITERION_TYPES.map((t) => ({ value: t.value, label: t.label }))}
          ariaLabel="Criterion type"
        />
        {judged ? (
          <Pill variant="info" title="Calls the LLM judge: adds latency and judge tokens per request.">LLM-judged</Pill>
        ) : (
          <Pill variant="neutral" title="Runs on this machine with no judge call.">deterministic</Pill>
        )}
        <TextInput
          value={c.name}
          onChange={(name) => onChange({ name })}
          placeholder="Name, e.g. on-scope"
          ariaLabel="Criterion name"
          className="w-auto min-w-[10rem] flex-1"
        />
        <Button size="sm" variant="ghost" iconLeft={Trash2} onClick={onRemove} aria-label={`Remove criterion ${c.name || c.id}`}>
          Remove
        </Button>
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2">
        <Labeled label="Decision">
          <SegmentedControl<Decision>
            size="sm"
            options={DECISIONS.map((d) => ({ value: d, label: d[0].toUpperCase() + d.slice(1) }))}
            value={c.decision}
            onChange={(decision) => onChange({ decision })}
          />
        </Labeled>
        <Labeled label="Severity">
          <Select value={c.severity} onChange={(v) => onChange({ severity: v as Severity })} options={SEVERITIES.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))} />
        </Labeled>
      </div>

      {judged && (
        <Labeled label="Definition (what the judge should decide)" stacked className="mt-2">
          <TextArea value={c.definition} onChange={(v) => onChange({ definition: v })} rows={2} placeholder="Allow only questions about using the Acme product" />
        </Labeled>
      )}
      {c.type === "denied_topics" && (
        <Labeled label="Topics" stacked className="mt-2" group>
          <EntityMultiPicker
            options={keepSelected(TEMPLATE_TOPIC_OPTIONS, c.topics, "Your topics")}
            value={c.topics}
            onChange={(topics) => onChange({ topics })}
            allowFreeId
            freeIdLabel="Add topic"
            placeholder="Pick a topic, or type one and press Enter…"
            ariaLabel="Topics"
          />
          <p className="mt-1 text-[11px] text-fg-3">
            Each topic matches whole words in any letter case, and a plural or possessive form counts:
            "competitor" also catches "competitors" and "competitor's", but "hack" does not catch "hacking". End a
            topic with * to match every word that starts with it: "hack*" catches "hacking" and "hacker". A phrase
            matches only with its words in order. A topic needs at least one letter or digit.
          </p>
        </Labeled>
      )}

      {isDetector(c.type) && (
        <DetectorFields type={c.type} categories={c.categories} action={c.action} onChange={(p) => onChange(p)} />
      )}
      <FailModeFields failMode={c.fail_mode} timeoutMs={c.timeout_ms} onChange={(p) => onChange(p)} />

      {issues.length > 0 && <IssueList issues={issues} />}
    </div>
  );
}

// DetectorFields edits a pii or secrets criterion's categories (none chosen =
// every one) and its action.
function DetectorFields({
  type,
  categories,
  action,
  onChange,
}: {
  type: string;
  categories?: string[];
  action?: DetectorAction;
  onChange: (p: { categories?: string[]; action?: DetectorAction }) => void;
}) {
  const vocab: readonly string[] = type === "pii" ? PII_CATEGORIES : SECRET_TYPES;
  const options = vocab.map((c) => ({ id: c, label: PII_CATEGORY_LABEL[c] ?? wordsFor({}, c), group: type === "pii" ? "Personal data" : "Secrets" }));
  return (
    <div className="mt-2 flex flex-wrap items-start gap-x-4 gap-y-2">
      <Labeled label="Categories (none chosen = every one)" stacked group className="min-w-[16rem] flex-1">
        <EntityMultiPicker
          options={options}
          value={categories ?? []}
          onChange={(next) => onChange({ categories: next.length ? next : undefined })}
          placeholder="Every category (MRN and dates of service only when chosen)"
          ariaLabel="Categories"
        />
      </Labeled>
      <Labeled label="Action">
        <Select
          value={action ?? ""}
          onChange={(v) => onChange({ action: (v || undefined) as DetectorAction | undefined })}
          options={DETECTOR_ACTIONS.filter((a) => a !== "deny").map((a) => ({ value: a, label: wordsFor(DETECTOR_ACTION_LABEL, a) }))}
          ariaLabel="Action"
        />
      </Labeled>
    </div>
  );
}

// FailModeFields edits a criterion's own fail mode and check deadline.
function FailModeFields({
  failMode,
  timeoutMs,
  onChange,
}: {
  failMode?: CriterionFailMode;
  timeoutMs?: number;
  onChange: (p: { fail_mode?: CriterionFailMode; timeout_ms?: number }) => void;
}) {
  return (
    <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2">
      <Labeled label="When the check cannot decide">
        <Select
          value={failMode ?? ""}
          onChange={(v) => onChange({ fail_mode: (v || undefined) as CriterionFailMode | undefined })}
          options={CRITERION_FAIL_MODES.map((f) => ({ value: f, label: wordsFor(CRITERION_FAIL_MODE_LABEL, f) }))}
          ariaLabel="When the check cannot decide"
        />
      </Labeled>
      <Labeled label="Check deadline in ms (0 for the default)">
        <NumberInput
          className="w-28"
          min={0}
          value={timeoutMs ?? 0}
          onChange={(n) => onChange({ timeout_ms: n > 0 ? Math.round(n) : undefined })}
          ariaLabel="Check deadline in ms"
        />
      </Labeled>
    </div>
  );
}

// SelectorFields edits applies_to; every list empty applies the policy to
// every request. On this machine a key is an app lane id.
export function SelectorFields({ value, onChange }: { value?: AdmissionSelector; onChange: (s: AdmissionSelector | undefined) => void }) {
  const cur = value ?? {};
  const set = (k: keyof AdmissionSelector, v: string) => {
    const list = v.split(",").map((x) => x.trim()).filter(Boolean);
    const next: AdmissionSelector = { ...cur, [k]: list.length ? list : undefined };
    const empty = !next.services?.length && !next.keys?.length && !next.models?.length && !next.tags?.length;
    onChange(empty ? undefined : next);
  };
  const fields: { key: keyof AdmissionSelector; label: string; placeholder: string }[] = [
    { key: "services", label: "Services", placeholder: "support-bot" },
    { key: "keys", label: "App lanes", placeholder: "chat" },
    { key: "models", label: "Models", placeholder: "gpt-5-nano" },
    { key: "tags", label: "Tags", placeholder: "prod" },
  ];
  return (
    <div className="mt-4">
      <h4 className="mb-1 text-[12px] font-semibold text-fg-1">Applies to</h4>
      <p className="text-[11px] text-fg-3">Leave every list empty to check every request. A request that does not name a value is never left out.</p>
      <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {fields.map((f) => (
          <Labeled key={f.key} label={`${f.label} (comma-separated)`} stacked>
            <TextInput value={(cur[f.key] ?? []).join(", ")} onChange={(v) => set(f.key, v)} placeholder={f.placeholder} ariaLabel={f.label} />
          </Labeled>
        ))}
      </div>
    </div>
  );
}

// OutputPolicyEditor edits this machine's output policy
// ([observability.admission.output], lane W2-GUARD-WIRE): the criteria
// checked on a model's output on an app lane (/up/<id>) before the app gets
// it, how much is held back while they run, the check deadline and the
// evaluation order. It applies with the input policy (one Apply).
export function OutputPolicyEditor({
  value,
  issues,
  onChange,
}: {
  value: NodeOutputPolicy;
  issues: LintIssue[];
  onChange: (p: NodeOutputPolicy) => void;
}) {
  const criteria = value.criteria ?? [];
  const patch = (p: Partial<NodeOutputPolicy>) => onChange({ ...value, ...p });
  const patchCriterion = (idx: number, c: Partial<OutputCriterion>) =>
    patch({ criteria: criteria.map((x, i) => (i === idx ? { ...x, ...c } : x)) });
  const hold = value.hold ?? "";
  const notes = outputPolicyNotes(value);
  return (
    <div className="mt-6 border-t border-line-2 pt-4">
      <h4 className="text-[12px] font-semibold text-fg-1">Output policy (app lanes)</h4>
      <p className="mt-0.5 text-[11px] text-fg-3">
        Checks a model's answer on an app lane before your app gets it. Observe releases everything and records what it
        would have blocked; Enforce holds the answer back as the mode below says.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-3">
        <Labeled label="Mode">
          <SegmentedControl<"off" | "observe" | "enforce">
            options={[
              { value: "off", label: "Off" },
              { value: "observe", label: "Observe" },
              { value: "enforce", label: "Enforce" },
            ]}
            value={value.mode || "observe"}
            onChange={(mode) => patch({ mode })}
          />
        </Labeled>
        <Toggle on={!!value.strict} onChange={(strict) => patch({ strict: strict || undefined })} label="Block when a check cannot decide" />
        <Labeled label="Hold back">
          <Select
            value={hold}
            onChange={(v) => {
              const h = v as OutputHold;
              patch({ hold: h || undefined, hold_chars: h === "hold_chars" ? value.hold_chars || 32 : undefined });
            }}
            options={OUTPUT_HOLDS.filter((h) => h !== "part_complete").map((h) => ({ value: h, label: wordsFor(OUTPUT_HOLD_LABEL, h) }))}
            ariaLabel="Hold back"
          />
        </Labeled>
        {hold === "hold_chars" && (
          <Labeled label="N characters">
            <NumberInput className="w-24" min={1} value={value.hold_chars ?? 0} onChange={(n) => patch({ hold_chars: n > 0 ? Math.round(n) : undefined })} ariaLabel="N characters" />
          </Labeled>
        )}
        <Labeled label="Check deadline in ms (0 for 2000)">
          <NumberInput className="w-28" min={0} value={value.check_timeout_ms ?? 0} onChange={(n) => patch({ check_timeout_ms: n > 0 ? Math.round(n) : undefined })} ariaLabel="Output check deadline" />
        </Labeled>
      </div>
      <p className="mt-1.5 text-[11px] text-fg-3">{wordsFor(OUTPUT_HOLD_GUARANTEE, hold)}</p>

      <SelectorFields value={value.applies_to} onChange={(applies_to) => patch({ applies_to })} />

      <div className="mt-4 flex items-center justify-between">
        <h4 className="text-[12px] font-semibold text-fg-1">Output criteria ({criteria.length})</h4>
        <Button
          size="sm"
          iconLeft={Plus}
          onClick={() => patch({ criteria: [...criteria, { id: newOutputCriterionId(criteria), type: "pii", decision: "deny", severity: "high" }] })}
        >
          Add output criterion
        </Button>
      </div>
      <div className="mt-2 space-y-3">
        {criteria.length === 0 && <EmptyState variant="inline" title="No output criteria" body="Nothing is checked and nothing is held." />}
        {criteria.map((c, idx) => (
          <OutputCriterionRow
            key={idx}
            c={c}
            issues={issues.filter((i) => i.criterion_id === c.id)}
            onChange={(p) => patchCriterion(idx, p)}
            onRemove={() => patch({ criteria: criteria.filter((_, i) => i !== idx) })}
          />
        ))}
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-2">
        <Labeled label="Evaluation order (comma-separated ids, empty = as listed)">
          <TextInput
            value={(value.order ?? []).join(", ")}
            onChange={(v) => {
              const order = v.split(",").map((x) => x.trim()).filter(Boolean);
              patch({ order: order.length ? order : undefined });
            }}
            placeholder={criteria.map((c) => c.id).join(", ")}
            ariaLabel="Evaluation order"
            className="min-w-[14rem]"
          />
        </Labeled>
        <Toggle on={!!value.chain} onChange={(chain) => patch({ chain: chain || undefined })} label="Chain redactions" />
      </div>

      {notes.length > 0 && (
        <Callout tone="warn" title="Check before applying" className="mt-3">
          <ul className="space-y-1">
            {notes.map((n) => (
              <li key={n}>{n}</li>
            ))}
          </ul>
        </Callout>
      )}
      {issues.filter((i) => !i.criterion_id).length > 0 && <IssueList issues={issues.filter((i) => !i.criterion_id)} />}
    </div>
  );
}

function OutputCriterionRow({
  c,
  issues,
  onChange,
  onRemove,
}: {
  c: OutputCriterion;
  issues: LintIssue[];
  onChange: (p: Partial<OutputCriterion>) => void;
  onRemove: () => void;
}) {
  const needs = OUTPUT_TYPE_NEEDS[c.type];
  return (
    <div className="rounded-2 border border-line-2 bg-bg-3/40 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={c.type}
          onChange={(v) => onChange({ type: v as OutputCriterionType })}
          options={OUTPUT_CRITERION_TYPES.map((t) => ({ value: t, label: wordsFor(OUTPUT_CRITERION_TYPE_LABEL, t) }))}
          ariaLabel="Output criterion type"
        />
        <TextInput value={c.name ?? ""} onChange={(name) => onChange({ name: name || undefined })} placeholder="Name" ariaLabel="Output criterion name" className="w-auto min-w-[10rem] flex-1" />
        <Button size="sm" variant="ghost" iconLeft={Trash2} onClick={onRemove} aria-label={`Remove output criterion ${c.name || c.id}`}>
          Remove
        </Button>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2">
        <Labeled label="Decision">
          <SegmentedControl<Decision>
            size="sm"
            options={DECISIONS.map((d) => ({ value: d, label: d[0].toUpperCase() + d.slice(1) }))}
            value={c.decision}
            onChange={(decision) => onChange({ decision })}
          />
        </Labeled>
        <Labeled label="Severity">
          <Select value={c.severity ?? "warn"} onChange={(v) => onChange({ severity: v as Severity })} options={SEVERITIES.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))} />
        </Labeled>
        {!needs.toolCallsOnly && (
          <Labeled label="Reads">
            <Select
              value={c.target ?? ""}
              onChange={(v) => onChange({ target: (v || undefined) as OutputTarget | undefined })}
              options={OUTPUT_TARGETS.filter((t) => t !== "text").map((t) => ({ value: t, label: wordsFor(OUTPUT_TARGET_LABEL, t) }))}
              ariaLabel="Reads"
            />
          </Labeled>
        )}
      </div>
      {c.type === "dangerous_actions" && (
        <p className="mt-1.5 text-[11px] text-fg-3">Checks each tool call against the coding-agent dangerous-action rules (R-101 to R-307).</p>
      )}
      {needs.definition && (
        <Labeled label="Definition (what the judge should decide)" stacked className="mt-2">
          <TextArea value={c.definition ?? ""} onChange={(v) => onChange({ definition: v || undefined })} rows={2} />
        </Labeled>
      )}
      {needs.topics && (
        <Labeled label="Topics (comma-separated)" stacked className="mt-2">
          <TextInput
            value={(c.topics ?? []).join(", ")}
            onChange={(v) => {
              const topics = v.split(",").map((x) => x.trim()).filter(Boolean);
              onChange({ topics: topics.length ? topics : undefined });
            }}
            ariaLabel="Output topics"
          />
        </Labeled>
      )}
      {(needs.tools || needs.toolCallsOnly || c.target === "tool_calls" || c.target === "both") && (
        <Labeled label={needs.tools ? "Tool names (comma-separated)" : "Only these tools (comma-separated, empty = every tool)"} stacked className="mt-2">
          <TextInput
            value={(c.tools ?? []).join(", ")}
            onChange={(v) => {
              const tools = v.split(",").map((x) => x.trim()).filter(Boolean);
              onChange({ tools: tools.length ? tools : undefined });
            }}
            placeholder="shell, edit"
            ariaLabel="Tool names"
          />
        </Labeled>
      )}
      {needs.detector && <DetectorFields type={c.type} categories={c.categories} action={c.action} onChange={(p) => onChange(p)} />}
      <FailModeFields failMode={c.fail_mode} timeoutMs={c.timeout_ms} onChange={(p) => onChange(p)} />
      {issues.length > 0 && <IssueList issues={issues} />}
    </div>
  );
}

// ---------------- Judge ----------------

// TEMPLATE_TOPIC_OPTIONS suggests the denied topics the shipped templates
// use; any other topic can still be typed (D-571: suggest known values).
const TEMPLATE_TOPIC_OPTIONS = uniqueSorted(
  TEMPLATE_CATALOG.flatMap((t) => (t.criteria ?? []).flatMap((c) => c.topics ?? [])),
).map((t) => ({ id: t, label: t, group: "From the templates" }));

function JudgeEditor({ configApi, saveAndRestart }: { configApi: ReturnType<typeof useApi<ConfigResponse>>; saveAndRestart: SaveAndRestart }) {
  const [draft, setDraft] = useState<JudgeConfig | null>(null);
  const models = useModelOptions();
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const j = configApi.data?.config.Observability.Judge;
    if (j) setDraft({ ...j });
  }, [configApi.data]);

  if (!draft) {
    return (
      <ChartShell title="Judge">
        {configApi.error ? (
          <ErrorState title="Couldn't load the judge settings" error={configApi.error} onRetry={configApi.reload} />
        ) : (
          <InlineLoading label="Loading judge settings" />
        )}
      </ChartShell>
    );
  }
  const hosting = judgeHosting(draft.BaseURL);
  const patch = (p: Partial<JudgeConfig>) => setDraft({ ...draft, ...p });

  async function save() {
    setBusy(true);
    await saveAndRestart("Judge", { Judge: draft });
    setBusy(false);
  }

  return (
    <ChartShell
      title={
        <span className="inline-flex items-center gap-2">
          Judge <HostMark host={draft.BaseURL} size={12} />{" "}
          <Pill variant="info" case="none">{hosting === "none" ? "Not set up" : judgeHostingLabel(hosting)}</Pill>
        </span>
      }
      sub="The model that decides judged criteria. A local address keeps requests on this machine. Needs a restart."
    >
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Labeled label="Model" stacked group>
          <SinglePicker
            options={keepSelected(models.options, draft.Model ? [draft.Model] : [])}
            value={draft.Model}
            onChange={(Model) => patch({ Model })}
            allowFree
            loading={models.loading}
            placeholder="qwen2.5:1.5b-instruct"
            ariaLabel="Judge model"
          />
        </Labeled>
        <Labeled label="Base URL" stacked>
          <Input value={draft.BaseURL} onChange={(e) => patch({ BaseURL: e.target.value })} placeholder="http://127.0.0.1:11434/v1" />
        </Labeled>
        <Labeled label="API key environment variable" stacked>
          <Input mono value={draft.APIKeyEnv} onChange={(e) => patch({ APIKeyEnv: e.target.value })} placeholder="OLLAMA_API_KEY" />
        </Labeled>
        <div className="grid grid-cols-3 gap-2">
          <Labeled label="Timeout (ms)" stacked><NumberInput min={0} value={draft.TimeoutMS} onChange={(n) => patch({ TimeoutMS: n })} /></Labeled>
          <Labeled label="Max tokens" stacked><NumberInput min={0} value={draft.MaxTokens} onChange={(n) => patch({ MaxTokens: n })} /></Labeled>
          <Labeled label="Context size" stacked><NumberInput min={0} value={draft.NumCtx} onChange={(n) => patch({ NumCtx: n })} /></Labeled>
        </div>
      </div>
      {hosting !== "local" && hosting !== "none" && (
        <Callout title="This judge runs off this machine" className="mt-3">
          Requests leave the machine with secrets scrubbed first. The key is read from the named variable, never stored here.
        </Callout>
      )}
      <div className="mt-4">
        <Button variant="primary" loading={busy} disabled={busy} onClick={() => void save()}>{busy ? "Saving" : "Save and restart"}</Button>
      </div>
    </ChartShell>
  );
}

// ---------------- Budget ----------------

function BudgetEditor({ configApi, saveAndRestart }: { configApi: ReturnType<typeof useApi<ConfigResponse>>; saveAndRestart: SaveAndRestart }) {
  const [draft, setDraft] = useState<BudgetConfig | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const b = configApi.data?.config.Observability.Admission.Budget;
    if (b) setDraft({ ...b });
  }, [configApi.data]);

  if (!draft) {
    return (
      <ChartShell title="Per-user budget">
        {configApi.error ? (
          <ErrorState title="Couldn't load the budget" error={configApi.error} onRetry={configApi.reload} />
        ) : (
          <InlineLoading label="Loading budget" />
        )}
      </ChartShell>
    );
  }
  const patch = (p: Partial<BudgetConfig>) => setDraft({ ...draft, ...p });

  async function save() {
    setBusy(true);
    await saveAndRestart("Budget", { Admission: { Budget: draft } });
    setBusy(false);
  }

  return (
    <ChartShell
      title="Per-user budget"
      sub="A spend cap for each end user. A breach is a deny, enforced only in enforce mode. Needs your app to name the end user."
    >
      <Toggle on={draft.Enabled} onChange={(Enabled) => patch({ Enabled })} label="Enforce per-user caps" />
      <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Labeled label="5-hour cap (USD)" stacked><NumberInput min={0} value={draft.PerUser5hUSD} onChange={(n) => patch({ PerUser5hUSD: n })} step={0.5} /></Labeled>
        <Labeled label="Weekly cap (USD)" stacked><NumberInput min={0} value={draft.PerUserWeeklyUSD} onChange={(n) => patch({ PerUserWeeklyUSD: n })} step={1} /></Labeled>
        <Labeled label="Monthly cap (USD)" stacked><NumberInput min={0} value={draft.PerUserMonthlyUSD} onChange={(n) => patch({ PerUserMonthlyUSD: n })} step={1} /></Labeled>
      </div>
      <Labeled label="End-user header on proxied requests" stacked className="mt-3">
        <Input mono value={draft.UserHeader} onChange={(e) => patch({ UserHeader: e.target.value })} placeholder="X-Superbased-User" className="w-full max-w-sm" />
      </Labeled>
      <div className="mt-4">
        <Button variant="primary" loading={busy} disabled={busy} onClick={() => void save()}>{busy ? "Saving" : "Save and restart"}</Button>
      </div>
    </ChartShell>
  );
}

