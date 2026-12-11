import { useState } from "react";
import { Button, Card, ConfirmButton } from "@/components/primitives";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { postTwin } from "@/lib/cliTwins";
import { CONFIG_MIGRATE_PATH, migrateChangeWords, migrateNeeded, type ConfigMigrateReply } from "@/lib/cliTwinsMisc";

// ConfigMigrateCard - Settings > Health "Settings file format": the web twin
// of `observer config migrate` (T18.3). The GET is the verb's --dry-run (what
// would change); Update rewrites config.toml to the current format (renamed
// keys, comments kept, a .bak first) and then asks the daemon to reload, as
// the verb does. The daemon also migrates at start, so this matters after a
// hand edit brings old key names back.

export function ConfigMigrateCard() {
  const plan = useApi<ConfigMigrateReply>(CONFIG_MIGRATE_PATH);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const p = plan.data;
  if (!p) return null;

  async function migrate() {
    setBusy(true);
    setErr("");
    setNote("");
    try {
      const out = await postTwin<ConfigMigrateReply>(CONFIG_MIGRATE_PATH, {});
      if (out.migrated) {
        const reload = await fetchJSON<{ reloaded: boolean }>("/api/config/reload", undefined, {
          method: "POST",
          headers: await localConfirmHeaders(),
          body: "{}",
        }).catch(() => ({ reloaded: false }));
        setNote(
          `Updated ${out.path} (format ${out.from_version} to ${out.to_version}); the old file is at ${out.path}.bak. ` +
            (reload.reloaded ? "The daemon reloaded it." : "It applies on the next start."),
        );
      } else {
        setNote(out.skipped ? `Skipped: ${out.skip_reason}` : "Already current. Nothing changed.");
      }
      plan.reload();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  const needed = migrateNeeded(p);
  return (
    <Card id="settings-config-migrate" title="Settings file format" sub="Renames old setting names in your settings file to their current names. Your values and comments are kept.">
      <div className="space-y-2 text-[12px]">
        {!p.exists && <p className="text-fg-2">There is no settings file yet at <code className="break-all font-mono">{p.path}</code>. Nothing to update.</p>}
        {p.exists && p.skipped && <p className="text-fg-2">Cannot update safely: {p.skip_reason}</p>}
        {p.exists && !p.skipped && !needed && <p className="text-fg-2">Current (format {p.to_version}). Nothing to update.</p>}
        {needed && (
          <>
            <p className="text-fg-2">
              Format {p.from_version} to {p.to_version}. These would change:
            </p>
            <ul className="list-disc pl-5 font-mono text-[11px] text-fg-1">
              {p.changes.map((c, i) => (
                <li key={i}>{migrateChangeWords(c)}</li>
              ))}
            </ul>
            <ConfirmButton
              size="sm"
              variant="primary"
              loading={busy}
              confirmLabel="Click again to update"
              armedNote="Writes your settings file (a .bak backup copy is saved next to it first)."
              onConfirm={() => void migrate()}
            >
              Update the file
            </ConfirmButton>
          </>
        )}
        <div>
          <Button size="sm" variant="ghost" onClick={() => plan.reload()}>
            Check again
          </Button>
        </div>
        {note && (
          <p role="status" className="text-fg-1">
            {note}
          </p>
        )}
        {err && (
          <p role="alert" className="text-danger">
            {err}
          </p>
        )}
      </div>
    </Card>
  );
}
