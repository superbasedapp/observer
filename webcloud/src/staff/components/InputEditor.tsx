// The availability input editors: one dialog to add or change one staff input
// of the availability envelope (org_controls, components, release_flags,
// assistant) and
// one to remove it. Both go through ChangeDialog, so every write shows the
// value it replaces, asks for a reason and a tick, and checks the passkey.
// The value is built and checked by lib/envelope (the signed body's rules).

import { useEffect, useMemo, useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { Button } from "@shared/primitives/Button";
import { Callout } from "@shared/primitives/Callout";
import { Input } from "@shared/primitives/Input";
import { Select } from "@shared/primitives/Select";
import { Textarea } from "@shared/primitives/Textarea";
import { deleteAvailability, getAssistantCatalog, setAvailability } from "../api";
import { staffKeys, useStaff, useStaffQuery } from "../session";
import {
  ASSISTANT_DEFAULTS,
  ASSISTANT_EFFORTS,
  ASSISTANT_NUMBER_RULES,
  assistantWorstCase,
  harnessWarning,
  hostCount,
  providerWarning,
  type AssistantCatalog,
  INFERENCE_STATES,
  KEY_RE,
  PLATFORM_KEY,
  REACHES,
  assistantDraftFrom,
  buildAssistant,
  buildOrgControl,
  buildReach,
  emptyOrgControlDraft,
  orgControlDraftFrom,
  reachDraftFrom,
  reachNeedsOrgs,
  unknownOrgWarnings,
  type AssistantDraft,
  type InferenceState,
  type OrgControlDraft,
  type ReachDraft,
  type Section,
} from "../lib/envelope";
import { ChangeDialog } from "./ChangeDialog";

export const SECTION_LABEL: Record<Section, string> = {
  org_controls: "org control",
  components: "component reach",
  release_flags: "release flag",
  assistant: "setup assistant settings",
};

/** useAssistantCatalog reads the hosts' assistant catalog when the console
 *  serves it (feature assistant_hosts); null otherwise, and the editor then
 *  checks only the row's own rules (the server still checks the hosts). */
export function useAssistantCatalog(on: boolean): AssistantCatalog | null {
  const staff = useStaff();
  const q = useStaffQuery(on && staff.feature("assistant_hosts") ? staffKeys.assistant : null, getAssistantCatalog);
  return q.data ?? null;
}

/** MODEL_MATCHES bounds the model select: the price list is long, so staff
 *  search it first. */
const MODEL_MATCHES = 200;

/** AssistantFields edits the one assistant draft: the kill switch, the
 *  provider, model, harness and effort, and the R-FB-4 caps. A blank field
 *  keeps each host's [platform.assistant] value (the R-FB-4 default unless a
 *  host set its own). Every choice is marked by the hosts' newest reports
 *  (catalog); one no host can serve is disabled with the reason. */
export function AssistantFields({ draft, onChange, catalog }: { draft: AssistantDraft; onChange: (d: AssistantDraft) => void; catalog?: AssistantCatalog | null }) {
  const keep = (v: string | number) => `keep the host's (default ${v})`;
  const [search, setSearch] = useState("");
  const fresh = catalog?.fresh_hosts ?? 0;
  const harness = catalog?.harnesses.find((h) => h.id === draft.harness);
  const provider = catalog?.providers.find((p) => p.id === draft.provider);
  const efforts = harness && harness.efforts.length > 0 ? harness.efforts : [...ASSISTANT_EFFORTS];
  const warning = harnessWarning(draft, catalog);
  const disclosure = providerWarning(draft, catalog);
  const models = useMemo(() => {
    const all = catalog?.models ?? [];
    const q = search.trim().toLowerCase();
    const hits = (q === "" ? all : all.filter((m) => m.id.toLowerCase().includes(q))).slice(0, MODEL_MATCHES);
    const chosen = all.find((m) => m.id === draft.model);
    return chosen && !hits.includes(chosen) ? [chosen, ...hits] : hits;
  }, [catalog, search, draft.model]);
  const usableEverywhere = (usable: number) => fresh === 0 || usable >= fresh;
  return (
    <div className="flex flex-col gap-3">
      <Select
        label="Free setup assistant"
        value={draft.state}
        onChange={(e) => onChange({ ...draft, state: e.target.value as AssistantDraft["state"] })}
        options={[
          { value: "config", label: "On where the host's config enables it" },
          { value: "off", label: "Switched off on every host (kill switch)" },
        ]}
        help="Switching it off stops answers on the platform's key only; an org's own model key keeps working. This row can never switch on an assistant a host's config left off."
      />
      {catalog ? (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <Select
              label="Provider"
              value={draft.provider}
              onChange={(e) => onChange({ ...draft, provider: e.target.value })}
              options={[
                { value: "", label: keep(ASSISTANT_DEFAULTS.provider) },
                ...catalog.providers.map((p) => ({
                  value: p.id,
                  label: `${p.label} (${hostCount(p.usable_hosts, fresh)})`,
                  disabled: !usableEverywhere(p.usable_hosts) && p.id !== draft.provider,
                })),
              ]}
              help={provider && !usableEverywhere(provider.usable_hosts) ? Object.entries(provider.reasons).map(([h, w]) => `${h}: ${w}`).join("; ") : undefined}
            />
            <Select
              label="Harness"
              value={draft.harness}
              onChange={(e) => onChange({ ...draft, harness: e.target.value })}
              options={[
                { value: "", label: keep(ASSISTANT_DEFAULTS.harness) },
                ...catalog.harnesses.map((h) => ({
                  value: h.id,
                  label: `${h.label} (${hostCount(h.usable_hosts, fresh)}${(h.providers ?? []).length > 0 ? `; calls ${(h.providers ?? []).join(", ")}` : h.provider_kinds.length > 0 ? `; speaks ${h.provider_kinds.join(", ")}` : ""})`,
                  disabled: !usableEverywhere(h.usable_hosts) && h.id !== draft.harness,
                })),
              ]}
              help={harness && !usableEverywhere(harness.usable_hosts) ? Object.entries(harness.reasons).map(([h, w]) => `${h}: ${w}`).join("; ") : undefined}
            />
            <Select
              label="Effort"
              value={draft.effort}
              onChange={(e) => onChange({ ...draft, effort: e.target.value })}
              options={[{ value: "", label: keep(ASSISTANT_DEFAULTS.effort) }, ...efforts.map((v) => ({ value: v, label: v }))]}
            />
          </div>
          {disclosure !== "" && (
            <Callout tone="warn" title={`About ${provider?.label ?? draft.provider}`}>
              {disclosure} Saving still works.
            </Callout>
          )}
          {warning !== "" && (
            <Callout tone="warn" title={`About ${harness?.label ?? draft.harness}`}>
              {warning} Saving still works.
            </Callout>
          )}
          <div className="flex flex-wrap items-end gap-3">
            <Input label="Search the price list" value={search} onChange={(e) => setSearch(e.target.value)} className="w-56" />
            <Select
              label="Model"
              value={draft.model}
              onChange={(e) => onChange({ ...draft, model: e.target.value })}
              options={[
                { value: "", label: keep(ASSISTANT_DEFAULTS.model) },
                ...models.map((m) => ({
                  value: m.id,
                  label: m.usable
                    ? `${m.id}: $${m.in_per_mtok}/$${m.out_per_mtok} per M tokens, worst case $${m.worst_case_usd.toFixed(4)}`
                    : `${m.id}: ${m.reason ?? "cannot run"}`,
                  disabled: !m.usable && m.id !== draft.model,
                })),
              ]}
              help={`From the price list (feed v${catalog.pricing_feed_version}). A model with no price, or whose worst case passes the org daily cap, cannot be picked.`}
            />
          </div>
        </>
      ) : (
        <div className="flex flex-wrap items-end gap-3">
          <Select
            label="Effort"
            value={draft.effort}
            onChange={(e) => onChange({ ...draft, effort: e.target.value })}
            options={[{ value: "", label: keep(ASSISTANT_DEFAULTS.effort) }, ...ASSISTANT_EFFORTS.map((v) => ({ value: v, label: v }))]}
          />
          <p className="text-[11.5px] text-fg-3">The hosts&apos; reports are not available here, so provider, model and harness keep each host&apos;s config.</p>
        </div>
      )}
      <div className="flex flex-wrap items-end gap-3">
        {ASSISTANT_NUMBER_RULES.map((r) => (
          <Input
            key={r.field}
            label={r.label}
            inputMode={r.integer ? "numeric" : "decimal"}
            placeholder={String(ASSISTANT_DEFAULTS[r.field])}
            value={draft[r.field]}
            onChange={(e) => onChange({ ...draft, [r.field]: e.target.value })}
            className="w-44"
          />
        ))}
      </div>
      <p className="text-[12px] text-fg-2" role="status">
        {assistantWorstCase(draft, catalog)}
      </p>
      <p className="text-[11.5px] text-fg-3">
        Every call stays under 100K prompt tokens on every host; that bound is not a setting. Each provider&apos;s key is a file on each host
        and is never part of this row: a provider is offered only where a host holds its key.
      </p>
      <p className="text-[11.5px] text-fg-3">
        A host whose config sets a lower dollars-per-org-per-day re-checks the row against its own settings and refuses one that cannot run
        there: the assistant is then unavailable on that host (it fails closed). A new provider and model pair is issued only after every
        host has checked that the provider serves the model.
      </p>
    </div>
  );
}


/** OrgControlFields edits one org_controls draft. */
export function OrgControlFields({ draft, onChange }: { draft: OrgControlDraft; onChange: (d: OrgControlDraft) => void }) {
  const platform = draft.key === PLATFORM_KEY;
  const setRow = (i: number, patch: Partial<OrgControlDraft["inference"][number]>) =>
    onChange({ ...draft, inference: draft.inference.map((r, j) => (j === i ? { ...r, ...patch } : r)) });
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-end gap-3">
        <Select
          label="Ingest"
          value={draft.ingest}
          disabled={platform}
          onChange={(e) => onChange({ ...draft, ingest: e.target.value as OrgControlDraft["ingest"] })}
          options={[
            { value: "none", label: "No ingest control" },
            { value: "pause", label: "Pause ingest" },
            { value: "throttle", label: "Throttle ingest" },
          ]}
          help={platform ? "Ingest is controlled per org only." : undefined}
        />
        {draft.ingest === "throttle" && (
          <Input
            label="Pushes a minute"
            inputMode="numeric"
            value={draft.rateText}
            onChange={(e) => onChange({ ...draft, rateText: e.target.value })}
            className="w-32"
          />
        )}
      </div>
      <div className="flex flex-col gap-2">
        <span className="text-[11.5px] font-medium text-fg-2">Inference (admission: new jobs; dispatch: queued and running jobs)</span>
        {draft.inference.length === 0 && <span className="text-[11.5px] text-fg-3">No inference control.</span>}
        {draft.inference.map((r, i) => (
          <div key={i} className="flex flex-wrap items-end gap-2">
            <Input label="Route" placeholder="every route" value={r.route} onChange={(e) => setRow(i, { route: e.target.value })} className="w-44" mono />
            <Select
              label="Admission"
              value={r.admission}
              onChange={(e) => setRow(i, { admission: e.target.value as InferenceState })}
              options={[...INFERENCE_STATES]}
            />
            <Select
              label="Dispatch"
              value={r.dispatch}
              onChange={(e) => setRow(i, { dispatch: e.target.value as InferenceState })}
              options={[...INFERENCE_STATES]}
            />
            <Button
              type="button"
              size="sm"
              variant="ghost"
              iconLeft={Trash2}
              onClick={() => onChange({ ...draft, inference: draft.inference.filter((_, j) => j !== i) })}
            >
              Remove
            </Button>
          </div>
        ))}
        <div>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            iconLeft={Plus}
            onClick={() => onChange({ ...draft, inference: [...draft.inference, { route: "", admission: "paused", dispatch: "on" }] })}
          >
            Add an inference control
          </Button>
        </div>
      </div>
    </div>
  );
}

/** ReachFields edits one components or release_flags draft. */
export function ReachFields({ draft, onChange }: { draft: ReachDraft; onChange: (d: ReachDraft) => void }) {
  return (
    <div className="flex flex-col gap-3">
      <Select
        label="Reach"
        value={draft.reach}
        onChange={(e) => onChange({ ...draft, reach: e.target.value as ReachDraft["reach"] })}
        options={REACHES.map((r) => ({ value: r, label: r }))}
      />
      {reachNeedsOrgs(draft.reach) && (
        <Textarea
          label={draft.reach === "except" ? "Org ids it is off for" : "Org ids"}
          help="One org id (UUID) per line."
          value={draft.orgsText}
          onChange={(e) => onChange({ ...draft, orgsText: e.target.value })}
          rows={3}
          mono
        />
      )}
      {draft.reach === "cohort" && <Input label="Cohort" value={draft.cohort} onChange={(e) => onChange({ ...draft, cohort: e.target.value })} mono />}
    </div>
  );
}

export interface InputEditorProps {
  open: boolean;
  section: Section;
  /** inputKey is the row's key; empty for a new row whose key is typed. */
  inputKey: string;
  /** before is the stored value (undefined for a new row). */
  before?: unknown;
  /** knownOrgs is the org registry's ids, for the unknown-org warning
   *  (null or absent: not read, no warning). */
  knownOrgs?: ReadonlySet<string> | null;
  onClose: () => void;
  onDone: () => void;
}

/** InputEditorDialog adds or changes one availability input. */
export function InputEditorDialog(p: InputEditorProps) {
  const [key, setKey] = useState(p.inputKey);
  const [org, setOrg] = useState<OrgControlDraft>(() => orgControlDraftFrom(p.inputKey, p.before));
  const [reach, setReach] = useState<ReachDraft>(() => reachDraftFrom(p.before));
  const [assistant, setAssistant] = useState<AssistantDraft>(() => assistantDraftFrom(p.before));
  const catalog = useAssistantCatalog(p.open && p.section === "assistant");
  useEffect(() => {
    if (!p.open) return;
    setKey(p.section === "assistant" ? PLATFORM_KEY : p.inputKey);
    setOrg(p.before === undefined ? emptyOrgControlDraft(p.inputKey) : orgControlDraftFrom(p.inputKey, p.before));
    setReach(reachDraftFrom(p.before));
    setAssistant(assistantDraftFrom(p.before));
  }, [p.open, p.section, p.inputKey, p.before]);

  const built =
    p.section === "org_controls"
      ? buildOrgControl({ ...org, key: key.trim() })
      : p.section === "assistant"
        ? buildAssistant(assistant, catalog)
        : buildReach(reach, p.section);
  const blocking = [...built.errors];
  if (p.section !== "org_controls" && p.section !== "assistant" && !KEY_RE.test(key.trim())) {
    blocking.unshift(`The ${p.section === "components" ? "component" : "flag"} id is 1 to 128 letters, digits or . _ : -`);
  }
  const warnings = p.section === "org_controls" || p.section === "assistant" ? [] : unknownOrgWarnings(reach, p.knownOrgs ?? null);
  const isNew = p.before === undefined;
  return (
    <ChangeDialog
      open={p.open}
      title={`${isNew ? "Add" : "Change"} ${SECTION_LABEL[p.section]}`}
      summary={
        <div className="flex flex-col gap-3">
          {p.section === "assistant" ? (
            <p className="text-[12px] text-fg-2">Every org (platform-wide)</p>
          ) : p.inputKey === "" ? (
            <Input
              label={p.section === "org_controls" ? `Org id (or "${PLATFORM_KEY}" for every org)` : p.section === "components" ? "Component id" : "Flag id"}
              value={key}
              onChange={(e) => {
                setKey(e.target.value);
                setOrg({ ...org, key: e.target.value.trim() });
              }}
              mono
            />
          ) : (
            <p className="text-[12px] text-fg-2">
              {p.section === "org_controls" && key === PLATFORM_KEY ? "Every org (platform-wide)" : <span className="font-mono">{key}</span>}
            </p>
          )}
          {p.section === "org_controls" ? (
            <OrgControlFields draft={org} onChange={setOrg} />
          ) : p.section === "assistant" ? (
            <AssistantFields draft={assistant} onChange={setAssistant} catalog={catalog} />
          ) : (
            <ReachFields draft={reach} onChange={setReach} />
          )}
          {warnings.length > 0 && (
            <ul className="flex flex-col gap-1 text-[11.5px] text-warn" role="status">
              {warnings.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          )}
          <p className="text-[11.5px] text-fg-3">
            The next availability envelope the control plane signs carries this; hosts apply it when they take that envelope.
          </p>
        </div>
      }
      before={p.before}
      after={built.value}
      blocking={blocking}
      confirmLabel={isNew ? "Add" : "Apply"}
      run={(reason) => setAvailability(p.section, key.trim(), built.value, reason).then(() => undefined)}
      onClose={p.onClose}
      onDone={p.onDone}
    />
  );
}

/** RemoveInputDialog removes one availability input. */
export function RemoveInputDialog(p: { open: boolean; section: Section; inputKey: string; before: unknown; onClose: () => void; onDone: () => void }) {
  return (
    <ChangeDialog
      open={p.open}
      title={`Remove ${SECTION_LABEL[p.section]}`}
      summary={
        <span>
          Remove the <span className="font-mono">{p.inputKey}</span> {SECTION_LABEL[p.section]}. The next envelope no longer carries it
          {p.section === "org_controls"
            ? ", so the org runs without this control."
            : p.section === "assistant"
              ? ", so every host runs the setup assistant on its own config."
              : ", so the compiled stage default applies."}
        </span>
      }
      before={p.before}
      after={null}
      destructive
      confirmLabel="Remove"
      run={(reason) => deleteAvailability(p.section, p.inputKey, reason)}
      onClose={p.onClose}
      onDone={p.onDone}
    />
  );
}
