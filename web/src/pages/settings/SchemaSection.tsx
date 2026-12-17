import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import clsx from "clsx";
import {
  Button,
  ChartShell,
  ConfirmButton,
  Icon,
  Input,
  JsonPreview,
  Pill,
  Select,
  Textarea,
  Toggle,
  Tooltip,
  SuccessCheck,
} from "@/components/primitives";
import type { ConfigResponse } from "@/lib/types";
import { markRestartPending } from "@/lib/restartPending";
import { ConfigSavePreview } from "@/components/ConfigSavePreview";
import {
  firstSentence,
  getByFieldPath,
  groupByTable,
  isScalarKind,
  leavesForSection,
  patchFingerprint,
  restartChip,
  sameValue,
  type ConfigKeyPatch,
  type ConfigKeysDryRun,
  type ConfigKeysError,
  type ConfigKeysResponse,
  type ConfigSchemaDescriptor,
  type ConfigSchemaLeaf,
  type LeafGroup,
} from "@/lib/configSchema";
import {
  ChevronDown,
  ChevronRight,
  Eye,
  RefreshCw,
  type LucideIcon,
} from "lucide-react";
import type { Tone } from "@shared/lib/tone";

// CHIP_TONE: a restart chip's tone (restartChip in @/lib/configSchema) as a
// Pill variant.
const CHIP_TONE: Readonly<Record<"ok" | "info" | "warn", Tone>> = {
  ok: "success",
  info: "neutral",
  warn: "warn",
};

// SchemaSection — the schema-driven settings renderer
// (docs/plans/dashboard-config-management-plan-2026-08-28.md §1.5 / P1-7).
//
// Every leaf of a Settings section that no hand-written form already
// covers renders here from GET /api/config/schema: a typed control per
// kind (bool switch, number, string, enum select, string list, key=value
// map), the block's Go doc comment as help text, a per-key restart chip
// DERIVED from the schema's restart class, a "confirm" badge on the
// sensitive tier, and honest read-only states for secrets ("set" / "not
// set" — never the value, never a replace field: plan §4.3 / C5 refuses
// credential writes through this surface), owner-elsewhere keys (naming
// the owner) and deprecated aliases (naming the replacement).
//
// Save is ONE batched PUT /api/config/keys carrying the etag the values
// were read under; a 409 names the keys that moved underneath and offers a
// reload instead of silently clobbering. A list/map edit re-serializes the
// file (comments elsewhere are lost, .bak keeps the prior version) — the
// UI says so BEFORE the save, once per session, driven by the leaf kind.
//
// Prominence (plan §1.5): primary leaves show; advanced collapse behind a
// per-group disclosure; expert additionally needs the page-level toggle.

const TIER_B_WARNED_KEY = "sb_config_tier_b_warned";

export function SchemaSection({
  section,
  title,
  config,
  schema,
  readOnly,
  excludeFieldPaths,
  onSaved,
  compact,
  icon,
}: {
  section: string;
  title?: string;
  /** The section glyph from the Settings SECTIONS table (card title). */
  icon?: LucideIcon;
  config: ConfigResponse | null;
  schema: ConfigSchemaDescriptor | null;
  readOnly?: boolean;
  // JSON field paths a hand-written form on the same page already edits.
  excludeFieldPaths?: Set<string>;
  onSaved: () => void;
  // Rendered as a trailing "More settings" card under a bespoke form.
  compact?: boolean;
}) {
  const leaves = useMemo(
    () => (schema ? leavesForSection(schema, section, excludeFieldPaths) : []),
    [schema, section, excludeFieldPaths],
  );
  const groups = useMemo(
    () => (schema ? groupByTable(schema, leaves) : []),
    [schema, leaves],
  );
  const [draft, setDraft] = useState<Record<string, unknown>>({});
  const [showExpert, setShowExpert] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [keyErrors, setKeyErrors] = useState<Record<string, string>>({});
  const [conflict, setConflict] = useState<string[] | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  // The dry-run preview (adapter-config plan section 5.5): Save is enabled
  // only for the exact batch the server last checked and diffed.
  const [preview, setPreview] = useState<{ fp: string; data: ConfigKeysDryRun } | null>(null);
  const [previewing, setPreviewing] = useState(false);
  // Tier-B (list/map) saves re-serialize config.toml, so the first one of a
  // session asks for a second click. The acknowledgement is remembered for
  // the session, exactly as the old native prompt did.
  const [tierBWarned, setTierBWarned] = useState(() => {
    try {
      return sessionStorage.getItem(TIER_B_WARNED_KEY) === "1";
    } catch {
      // no storage: ask every time
      return false;
    }
  });

  // A config refresh (after save / reload) invalidates the draft.
  useEffect(() => {
    setDraft({});
    setConflict(null);
    setKeyErrors({});
    setPreview(null);
  }, [config?.config_etag]);

  const current = (leaf: ConfigSchemaLeaf): unknown =>
    getByFieldPath(config?.config, leaf.field_path);
  const shown = (leaf: ConfigSchemaLeaf): unknown =>
    leaf.path in draft ? draft[leaf.path] : current(leaf);

  const dirtyLeaves = leaves.filter(
    (l) => l.path in draft && !sameValue(draft[l.path], current(l)),
  );
  const dirty = dirtyLeaves.length > 0;
  // list / map / table leaves: saving one re-serializes the whole file.
  const tierBDirty = dirtyLeaves.filter((l) => !isScalarKind(l.kind));
  const needsRewriteConfirm = tierBDirty.length > 0 && !tierBWarned;
  const draftPatches: ConfigKeyPatch[] = dirtyLeaves.map((l) => ({
    key: l.path,
    value: draft[l.path],
    was: current(l),
  }));
  const fp = patchFingerprint(config?.config_etag ?? "", draftPatches);
  const previewFresh = preview !== null && preview.fp === fp;

  function setValue(leaf: ConfigSchemaLeaf, v: unknown) {
    setDraft((d) => ({ ...d, [leaf.path]: v }));
    setSavedMsg(null);
    setKeyErrors((ke) => {
      if (!(leaf.path in ke)) return ke;
      const next = { ...ke };
      delete next[leaf.path];
      return next;
    });
  }

  function reset() {
    setDraft({});
    setErr(null);
    setKeyErrors({});
    setConflict(null);
    setSavedMsg(null);
    setPreview(null);
  }

  // putKeys sends one PUT /api/config/keys and returns the parsed body, or
  // records the failure (conflict / per-key errors) and returns null.
  async function putKeys<T>(patches: ConfigKeyPatch[], dryRun: boolean): Promise<T | null> {
    if (!config) return null;
    const res = await fetch("/api/config/keys", {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        ...(config.confirm_token ? { "X-Observer-Confirm": config.confirm_token } : {}),
      },
      body: JSON.stringify({ base_etag: config.config_etag ?? "", patches, ...(dryRun ? { dry_run: true } : {}) }),
    });
    const text = await res.text();
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = null;
    }
    if (!res.ok) {
      const e = (body ?? {}) as ConfigKeysError;
      if (res.status === 409 && e.error === "config_changed") {
        setConflict(e.diverged_keys ?? []);
        setErr(e.message ?? "config.toml changed outside this page");
        return null;
      }
      if (e.key_errors && e.key_errors.length > 0) {
        const ke: Record<string, string> = {};
        for (const k of e.key_errors) ke[k.key] = k.message;
        setKeyErrors(ke);
      }
      throw new Error(e.message || text || `HTTP ${res.status}`);
    }
    return body as T;
  }

  // runPreview is the dry run every save starts with: the server checks the
  // batch and returns the masked diff of what it would write.
  async function runPreview() {
    if (!config || !dirty) return;
    setPreviewing(true);
    setErr(null);
    setKeyErrors({});
    setConflict(null);
    setSavedMsg(null);
    try {
      const out = await putKeys<ConfigKeysDryRun>(draftPatches, true);
      setPreview(out ? { fp, data: out } : null);
    } catch (e: unknown) {
      setPreview(null);
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setPreviewing(false);
    }
  }

  async function save() {
    if (!config || !dirty) return;
    // The confirm step itself is the Save control (see ConfirmButton
    // below) — reaching here means it was given, but the ack is only
    // recorded once the save actually SUCCEEDS (below). Recording it here
    // (before the fetch) meant a 409/5xx left the ack set while the edit
    // that triggered it was never applied, so the very next Save fired
    // unconfirmed against a rewrite it never got a confirmed "yes" for.
    const willConsumeTierBConfirm = tierBDirty.length > 0 && !tierBWarned;
    setBusy(true);
    setErr(null);
    setKeyErrors({});
    setConflict(null);
    setSavedMsg(null);
    try {
      const out = await putKeys<ConfigKeysResponse>(draftPatches, false);
      if (!out) return;
      setPreview(null);
      const parts: string[] = [];
      if (out.applied_live_keys.length > 0) parts.push(`${out.applied_live_keys.length} applied now`);
      if (out.next_spawn_keys.length > 0) parts.push(`${out.next_spawn_keys.length} apply to new sessions`);
      if (out.restart_required_keys.length > 0) parts.push(`${out.restart_required_keys.length} apply on restart`);
      if (out.write_mode === "noop") parts.push("nothing changed");
      let msg = parts.length > 0 ? `Saved - ${parts.join(", ")}.` : "Saved.";
      if (out.write_mode === "reserialize") {
        msg += " The file was re-serialized (comments not preserved; prior version in .bak).";
      }
      // Only now — the save actually landed — is the rewrite confirmation
      // remembered for the rest of the session.
      if (willConsumeTierBConfirm) {
        setTierBWarned(true);
        try {
          sessionStorage.setItem(TIER_B_WARNED_KEY, "1");
        } catch {
          // ignore
        }
      }
      setSavedMsg(msg);
      if (out.restart_required_keys.length > 0) {
        markRestartPending(section, out.restart_required_keys);
      }
      onSaved();
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const hasExpert = leaves.some((l) => l.prominence === "expert");
  const hasSecret = leaves.some((l) => l.secret);

  const body = (
    <div className="space-y-4">
      {!schema && (
        <p className="rounded-2 border border-dashed border-line-2 bg-bg-3/40 px-3 py-2 text-[11.5px] text-fg-3">
          Settings schema unavailable - the schema is served to the owner-local
          dashboard only (GET /api/config/schema is a Local route), or this
          daemon predates it.
        </p>
      )}
      {schema && leaves.length === 0 && !compact && (
        <p className="rounded-2 border border-dashed border-line-2 bg-bg-3/40 px-3 py-2 text-[11.5px] text-fg-3">
          No schema-driven settings map to this section.
        </p>
      )}
      {groups.map((g) => (
        <GroupCard
          key={g.path}
          group={g}
          showExpert={showExpert}
          shown={shown}
          current={current}
          draft={draft}
          keyErrors={keyErrors}
          hasValue={(l) => Boolean(config?.redacted_secrets?.[l.path])}
          onChange={setValue}
          disabled={Boolean(readOnly) || busy}
        />
      ))}
      {(leaves.length > 0 || compact) && (
        <div className="flex flex-wrap items-center gap-3 border-t border-line-1 pt-3">
          <Button
            iconLeft={Eye}
            onClick={() => void runPreview()}
            disabled={!dirty || busy || previewing || readOnly || !config}
            loading={previewing}
          >
            Check and preview
          </Button>
          <ConfirmButton
            onConfirm={save}
            requireConfirm={needsRewriteConfirm}
            confirmLabel="Confirm rewrite"
            armedNote={
              <>
                Saving{" "}
                <span className="font-mono">
                  {tierBDirty.map((l) => l.path).join(", ")}
                </span>{" "}
                re-serializes {config?.config_path || "config.toml"}. Comments
                and formatting elsewhere are not preserved; the previous
                version is kept as config.toml.bak.
              </>
            }
            variant="primary"
            armedVariant="danger"
            timeoutMs={8000}
            disabled={!dirty || busy || readOnly || !config || !previewFresh}
            loading={busy}
            title={readOnly ? "Managed by your organization" : undefined}
          >
            {busy ? "Saving…" : dirty ? `Save ${dirtyLeaves.length} change${dirtyLeaves.length === 1 ? "" : "s"}` : "Save"}
          </ConfirmButton>
          <Button onClick={reset} disabled={!dirty || busy}>
            Reset
          </Button>
          {hasExpert && (
            <label className="flex items-center gap-1.5 text-[11px] text-fg-3">
              <input
                type="checkbox"
                checked={showExpert}
                onChange={(e) => setShowExpert(e.target.checked)}
              />
              show expert settings
            </label>
          )}
          {savedMsg && <SuccessCheck label={savedMsg} className="!text-[11.5px]" />}
          {err && !conflict && <span className="text-[11.5px] text-danger">{err}</span>}
        </div>
      )}
      {dirty && !previewFresh && !readOnly && (
        <p className="text-[11px] text-fg-4">Check and preview first: Save applies exactly the change the preview shows.</p>
      )}
      {previewFresh && preview && <ConfigSavePreview data={preview.data} />}
      {conflict && (
        <div className="rounded-2 border border-warn/40 bg-warn-soft px-3 py-2 text-[11.5px] text-fg-2">
          <div className="font-semibold text-warn">config.toml changed outside this page</div>
          <div className="mt-0.5">
            {conflict.length > 0 ? (
              <>
                These keys moved under you:{" "}
                <span className="font-mono">{conflict.join(", ")}</span>.
              </>
            ) : (
              <>None of the keys you edited moved, but the file did.</>
            )}{" "}
            Reload to see the current values, then re-apply your edits.
          </div>
          <Button
            variant="soft"
            size="sm"
            iconLeft={RefreshCw}
            onClick={() => onSaved()}
            className="mt-2"
          >
            Reload values
          </Button>
        </div>
      )}
      {hasSecret && (
        <p className="text-[10.5px] text-fg-4">
          Credentials are never shown or written here - set them by editing{" "}
          <span className="font-mono">{config?.config_path || "config.toml"}</span> directly.
        </p>
      )}
    </div>
  );

  if (compact) {
    return (
      <section className="rounded-3 border border-line-2 bg-bg-2 p-4">
        <header className="mb-3 border-b border-line-1 pb-2">
          <h4 className="text-[12px] font-semibold uppercase tracking-[0.06em] text-fg-1">
            More settings
          </h4>
          <p className="mt-1 text-[11.5px] leading-snug text-fg-3">
            Every other key of this section, rendered from the daemon's config
            schema. Scalar edits keep your comments; each key says when it applies.
          </p>
        </header>
        {body}
      </section>
    );
  }
  return (
    <ChartShell
      title={title ?? section}
      icon={icon}
      sub="Rendered from the daemon's config schema. Scalar edits keep your comments and formatting; each key says whether it applies now, to new sessions, or on restart."
    >
      {body}
    </ChartShell>
  );
}

/** GroupCard is one [table] of settings (exported for its component test). */
export function GroupCard({
  group,
  showExpert,
  shown,
  current,
  draft,
  keyErrors,
  hasValue,
  onChange,
  disabled,
}: {
  group: LeafGroup;
  showExpert: boolean;
  shown: (l: ConfigSchemaLeaf) => unknown;
  current: (l: ConfigSchemaLeaf) => unknown;
  draft: Record<string, unknown>;
  keyErrors: Record<string, string>;
  hasValue: (l: ConfigSchemaLeaf) => boolean;
  onChange: (l: ConfigSchemaLeaf, v: unknown) => void;
  disabled: boolean;
}) {
  // ?key=<config path> (settingKeyHref) opens the row it names: an
  // advanced row's fold starts open and an expert row shows without the
  // expert switch, so a link from another page lands on the setting itself.
  const [params] = useSearchParams();
  const target = params.get("key") ?? "";
  const [advancedOpen, setAdvancedOpen] = useState(() =>
    group.leaves.some((l) => l.path === target && l.prominence === "advanced"),
  );
  const primary = group.leaves.filter((l) => l.prominence === "primary");
  const advanced = group.leaves.filter((l) => l.prominence === "advanced");
  const expert = group.leaves.filter((l) => l.prominence === "expert" && (showExpert || l.path === target));
  const hidden = group.leaves.length - primary.length - advanced.length - expert.length;
  // U-14: the user-facing help (web/cfgschema/help.go), never the raw Go
  // doc comment. An older daemon's schema without help shows nothing here.
  const help = group.table?.help;
  return (
    // U-15: the rows below lay out against this card's own width (a
    // container query), not the viewport: at a laptop width the page's rail
    // and aside leave the card narrow, and a viewport breakpoint squeezed
    // the value column beside a fixed 220 px label column.
    <section className="rounded-3 border border-line-2 bg-bg-2 p-4 [container-type:inline-size]">
      <header className="mb-3 border-b border-line-1 pb-2">
        <h4 className="font-mono text-[12px] font-semibold text-fg-1">[{group.path}]</h4>
        {help && (
          <Tooltip content={<span className="whitespace-pre-wrap">{help}</span>} maxWidth={480}>
            <p tabIndex={0} className="mt-1 cursor-help text-[11.5px] leading-snug text-fg-3 focus:outline-none">
              {firstSentence(help)}
            </p>
          </Tooltip>
        )}
      </header>
      <div className="space-y-3">
        {primary.map((l) => (
          <LeafRow key={l.path} targeted={l.path === target} leaf={l} value={shown(l)} dirty={l.path in draft && !sameValue(draft[l.path], current(l))} error={keyErrors[l.path]} hasValue={hasValue(l)} onChange={onChange} disabled={disabled} />
        ))}
        {advanced.length > 0 && (
          <div className="border-t border-line-1 pt-2">
            <button
              type="button"
              onClick={() => setAdvancedOpen((o) => !o)}
              aria-expanded={advancedOpen}
              className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-[0.06em] text-fg-3 hover:text-fg-1"
            >
              <Icon icon={advancedOpen ? ChevronDown : ChevronRight} size="xs" /> Advanced ({advanced.length})
            </button>
            {advancedOpen && (
              <div className="mt-3 space-y-3">
                {advanced.map((l) => (
                  <LeafRow key={l.path} targeted={l.path === target} leaf={l} value={shown(l)} dirty={l.path in draft && !sameValue(draft[l.path], current(l))} error={keyErrors[l.path]} hasValue={hasValue(l)} onChange={onChange} disabled={disabled} />
                ))}
              </div>
            )}
          </div>
        )}
        {expert.length > 0 && (
          <div className="border-t border-line-1 pt-2">
            <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-fg-3">Expert</div>
            <div className="mt-3 space-y-3">
              {expert.map((l) => (
                <LeafRow key={l.path} targeted={l.path === target} leaf={l} value={shown(l)} dirty={l.path in draft && !sameValue(draft[l.path], current(l))} error={keyErrors[l.path]} hasValue={hasValue(l)} onChange={onChange} disabled={disabled} />
              ))}
            </div>
          </div>
        )}
        {hidden > 0 && (
          <p className="text-[10.5px] text-fg-4">
            {hidden} expert setting{hidden === 1 ? "" : "s"} hidden - enable "show expert settings" below.
          </p>
        )}
      </div>
    </section>
  );
}

function LeafRow({
  targeted,
  leaf,
  value,
  dirty,
  error,
  hasValue,
  onChange,
  disabled,
}: {
  /** targeted: the page's ?key= names this row; it scrolls into view once and is outlined. */
  targeted?: boolean;
  leaf: ConfigSchemaLeaf;
  value: unknown;
  dirty: boolean;
  error?: string;
  hasValue: boolean;
  onChange: (l: ConfigSchemaLeaf, v: unknown) => void;
  disabled: boolean;
}) {
  const rowRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (targeted) rowRef.current?.scrollIntoView({ block: "center" });
  }, [targeted]);
  const chip = restartChip(leaf.restart);
  const key = leaf.path.slice(leaf.path.lastIndexOf(".") + 1);
  const editable = !leaf.secret && leaf.tier !== "owner_elsewhere" && leaf.kind !== "table";
  return (
    <div
      ref={rowRef}
      id={`setting-${leaf.path}`}
      data-targeted={targeted ? "true" : undefined}
      className={clsx(
        "grid grid-cols-1 gap-1.5 [@container(min-width:640px)]:grid-cols-[200px_minmax(0,1fr)] [@container(min-width:640px)]:items-start [@container(min-width:640px)]:gap-4",
        dirty && "rounded-2 bg-accent/5",
        targeted && "rounded-2 ring-2 ring-accent/60 ring-offset-2 ring-offset-bg-2",
      )}
    >
      <div className="min-w-0 [@container(min-width:640px)]:pt-1.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="font-mono text-[11.5px] font-semibold text-fg-1" title={leaf.path}>
            {key}
          </span>
          <Pill
            variant={CHIP_TONE[chip.tone]}
            title={
              leaf.restart === "restart"
                ? "Binds at daemon start - the running daemon keeps the old value until restarted"
                : leaf.restart === "next_spawn"
                  ? "Read by each new session / subprocess, not by this daemon"
                  : "An existing hot-reload seam applies this on save"
            }
          >
            {chip.label}
          </Pill>
          {leaf.tier === "sensitive" && (
            <Pill title="Sensitive: saving needs the page's confirm token and writes an audit row">
              confirm
            </Pill>
          )}
          {leaf.deprecated && <Pill variant="warn">deprecated</Pill>}
        </div>
        {leaf.help && (
          <div className="mt-1 text-[11px] leading-snug text-fg-3" title={leaf.help}>
            {firstSentence(leaf.help)}
          </div>
        )}
        {leaf.deprecated && (
          <div className="mt-1 text-[10.5px] text-warn">{leaf.deprecated}</div>
        )}
        {!editable && !leaf.secret && leaf.owned_by && (
          <div className="mt-1 text-[10.5px] text-fg-4">Read-only here - owned by {leaf.owned_by}</div>
        )}
      </div>
      <div>
        {leaf.secret ? (
          <SecretState hasValue={hasValue} />
        ) : editable ? (
          <LeafInput leaf={leaf} value={value} onChange={(v) => onChange(leaf, v)} disabled={disabled} />
        ) : (
          <ReadOnlyValue value={value} />
        )}
        {error && <div className="mt-1 text-[11px] text-danger">{error}</div>}
      </div>
    </div>
  );
}

function SecretState({ hasValue }: { hasValue: boolean }) {
  return (
    <div className="flex flex-wrap items-center gap-2 [@container(min-width:640px)]:pt-1">
      <Pill variant={hasValue ? "success" : "neutral"}>{hasValue ? "set" : "not set"}</Pill>
      <span className="text-[10.5px] text-fg-4">credential - never shown; edit config.toml to change</span>
    </div>
  );
}

// A list / map / table value is structured, so it renders pretty-printed
// and copyable rather than flattened onto one unreadable line. JsonPreview
// also fills with bg-bg-3 — bg-bg-1 equals the card fill in the light
// theme, which made the old block edgeless.
function ReadOnlyValue({ value }: { value: unknown }) {
  return <JsonPreview value={value} maxHeight={120} emptyLabel="(unset)" />;
}

function LeafInput({
  leaf,
  value,
  onChange,
  disabled,
}: {
  leaf: ConfigSchemaLeaf;
  value: unknown;
  onChange: (v: unknown) => void;
  disabled: boolean;
}) {
  switch (leaf.kind) {
    case "bool": {
      const on = Boolean(value);
      return (
        <div className="[@container(min-width:640px)]:pt-1">
          <Toggle on={on} onChange={onChange} disabled={disabled} label={on ? "enabled" : "disabled"} />
        </div>
      );
    }
    case "int":
    case "float":
      return (
        <Input
          mono
          type="number"
          disabled={disabled}
          value={value == null || value === "" ? "" : Number(value)}
          min={leaf.min}
          max={leaf.max}
          step={leaf.kind === "int" ? 1 : "any"}
          onChange={(e) => {
            const n = e.target.valueAsNumber;
            onChange(Number.isFinite(n) ? n : 0);
          }}
        />
      );
    case "string":
      if (leaf.enum && leaf.enum.length > 0) {
        return (
          <Select
            mono
            disabled={disabled}
            options={leaf.enum}
            value={String(value ?? "")}
            onChange={(e) => onChange(e.target.value)}
          />
        );
      }
      return (
        <Input
          mono
          type="text"
          disabled={disabled}
          value={value == null ? "" : String(value)}
          onChange={(e) => onChange(e.target.value)}
        />
      );
    case "string_list": {
      const arr = Array.isArray(value) ? (value as unknown[]).map(String) : [];
      return <ListInput items={arr} onChange={onChange} disabled={disabled} />;
    }
    case "string_map": {
      const obj = value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
      return <MapInput entries={obj} onChange={onChange} disabled={disabled} />;
    }
    default:
      return <ReadOnlyValue value={value} />;
  }
}

// ListInput edits a []string as one item per line (commas are legal inside
// items such as ignore patterns, so lines, not commas, delimit).
function ListInput({
  items,
  onChange,
  disabled,
}: {
  items: string[];
  onChange: (v: unknown) => void;
  disabled: boolean;
}) {
  const [text, setText] = useState(items.join("\n"));
  useEffect(() => {
    setText(items.join("\n"));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [items.join("\n")]);
  return (
    <Textarea
      mono
      className="min-h-[64px]"
      disabled={disabled}
      value={text}
      placeholder="one item per line"
      onChange={(e) => {
        setText(e.target.value);
        onChange(
          e.target.value
            .split("\n")
            .map((s) => s.trim())
            .filter(Boolean),
        );
      }}
    />
  );
}

// MapInput edits a map[string]string as `key = value` lines.
function MapInput({
  entries,
  onChange,
  disabled,
}: {
  entries: Record<string, unknown>;
  onChange: (v: unknown) => void;
  disabled: boolean;
}) {
  const render = (o: Record<string, unknown>) =>
    Object.keys(o)
      .sort()
      .map((k) => `${k} = ${String(o[k] ?? "")}`)
      .join("\n");
  const [text, setText] = useState(render(entries));
  const key = render(entries);
  useEffect(() => {
    setText(key);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return (
    <Textarea
      mono
      className="min-h-[64px]"
      disabled={disabled}
      value={text}
      placeholder="key = value, one per line"
      onChange={(e) => {
        setText(e.target.value);
        const out: Record<string, string> = {};
        for (const line of e.target.value.split("\n")) {
          const i = line.indexOf("=");
          if (i < 0) continue;
          const k = line.slice(0, i).trim();
          if (!k) continue;
          out[k] = line.slice(i + 1).trim();
        }
        onChange(out);
      }}
    />
  );
}
