import { useEffect, useState } from "react";
import { useLocation } from "react-router-dom";
import { GatedLink } from "@/components/GatedLink";
import { Select } from "@/components/primitives";
import type { ConfigResponse } from "@/lib/types";
import { LLMRTHostsEditor } from "@/components/secassess/LLMRTHostsEditor";
import { AssessDueUndo } from "@/components/secassess/AssessDue";
import { markRestartPending } from "@/lib/restartPending";
import type { ConfigKeysDryRun, ConfigKeysResponse } from "@/lib/configSchema";
import { putConfigKeys } from "@/lib/configKeysPut";
import {
  codeSecurityOptionLabel,
  codeSecurityParse,
  codeSecurityPatch,
  codeSecurityRows,
  codeSecurityValue,
  type CodeSecuritySetting,
  type CodeSecurityValue,
} from "@/lib/codeSecuritySettings";
import type { ComponentsView } from "@/lib/componentState";

// CodeSecurityCard - Settings > Guard > Code security (security pillar
// plan section 6.5, Phase A). The node-dashboard home of the module's
// [security.*] keys: one picker per settings-contract row, written through
// PUT /api/config/keys (a dry run first, then the write under the same
// etag; lib/configKeysPut.ts). Rendered only while the `security`
// component is active; loaded as its own chunk, so an inactive or omitted
// module adds nothing to the page.

function SettingRow({
  row,
  config,
  readOnly,
  onSaved,
}: {
  row: CodeSecuritySetting;
  config: ConfigResponse | null;
  readOnly?: boolean;
  onSaved: () => void;
}) {
  const current = codeSecurityValue(config?.config, row);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  // write is the one write path of a row: a dry run first, then the write under the same etag. It throws the daemon's own words when either refuses.
  async function write(patch: NonNullable<ReturnType<typeof codeSecurityPatch>>) {
    if (!config) return;
    await putConfigKeys<ConfigKeysDryRun>(config, [patch], true);
    const out = await putConfigKeys<ConfigKeysResponse>(config, [patch], false);
    if (out.restart_required_keys.length > 0) markRestartPending("guard", out.restart_required_keys);
    onSaved();
  }

  async function choose(next: CodeSecurityValue | null) {
    if (next === null) return;
    const patch = codeSecurityPatch(row, current, next);
    if (!config || !patch) return;
    setBusy(true);
    setErr(null);
    try {
      await write(patch);
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  if (current === null) {
    return (
      <div className="text-fg-3">
        {row.label}: value unavailable from this daemon.
      </div>
    );
  }
  if (row.editor === "hosts" && Array.isArray(current)) {
    // A row the developer writes (the hosts of the LLM red team) is an editor, not a picker.
    return (
      <div id={row.key}>
        <LLMRTHostsEditor
          label={row.label}
          help={row.help}
          current={current}
          disabled={readOnly || !config}
          title={readOnly ? "Managed by your organization" : undefined}
          onSave={async (hosts) => {
            const patch = codeSecurityPatch(row, current, hosts);
            if (patch) await write(patch);
          }}
          testId={`code-security-setting-${row.key}`}
        />
      </div>
    );
  }
  return (
    // The row's config key is its element id, so a link can open the card on one switch (#security.assessments.probe_helper).
    <div id={row.key}>
      <Select
        label={row.label}
        help={row.help}
        value={String(current)}
        disabled={busy || readOnly || !config}
        title={readOnly ? "Managed by your organization" : undefined}
        onChange={(e) => void choose(codeSecurityParse(row, e.target.value))}
        options={row.values.map((v) => ({
          value: String(v),
          label: codeSecurityOptionLabel(row, v),
        }))}
        data-testid={`code-security-setting-${row.key}`}
      />
      {err && <p className="m-0 mt-1 text-danger">{err}</p>}
    </div>
  );
}

export function CodeSecurityCard({
  config,
  components,
  securitySelected,
  readOnly,
  onSaved,
}: {
  config: ConfigResponse | null;
  components: ComponentsView | null | undefined;
  /** GET /api/components/state's security_selected (the opt-in rule). */
  securitySelected: readonly string[] | null | undefined;
  readOnly?: boolean;
  onSaved: () => void;
}) {
  // A link to one setting (the fragment is the row's config key, lib/secAssess's ASSESS_HELPER_SETTING for one) scrolls that row into view and puts focus on its picker, once the daemon's config has loaded so the row is a picker and not a placeholder.
  const { hash } = useLocation();
  const loaded = config != null;
  useEffect(() => {
    const id = decodeURIComponent(hash.replace(/^#/, ""));
    if (id === "" || !loaded) return;
    const row = document.getElementById(id);
    if (!row || !row.closest("[data-testid='code-security-card']")) return;
    row.scrollIntoView({ block: "center" });
    row.querySelector<HTMLElement>("select, input, textarea, button")?.focus({ preventScroll: true });
  }, [hash, loaded]);
  return (
    <div className="mt-4 rounded-3 border border-line-2 bg-bg-2 p-4 text-[11.5px]" data-testid="code-security-card">
      <div className="flex flex-wrap items-center gap-2">
        <div className="text-[12px] font-semibold text-fg-1">Code security</div>
        <GatedLink to="/code-security" className="text-accent hover:underline">
          Open Code security
        </GatedLink>
      </div>
      <p className="m-0 mt-1 text-fg-3">
        Settings of the security module (component security). Changes take effect after the daemon restarts, except the custom scanner schedule rows, which apply within 15 minutes.
      </p>
      <p className="m-0 mt-1 text-fg-3">
        Turning Code security off in Settings &gt; Components also turns off its parts (Secret detection, Code rules):
        they need it. A config file that removes only security keeps it on while a part stays selected, and the
        daemon warns which part to remove too.
      </p>
      <div className="mt-3 grid gap-3">
        {codeSecurityRows(components, securitySelected).map((row) => (
          <SettingRow key={row.key} row={row} config={config} readOnly={readOnly} onSaved={onSaved} />
        ))}
      </div>
      {/* The Due reminders a person hid or turned off, each with its undo (lane A8, beta): a choice made on a chip is never a dead end. */}
      <AssessDueUndo />
    </div>
  );
}
