import { useState } from "react";
import { Button, Card, Input } from "@/components/primitives";
import { postTwin } from "@/lib/cliTwins";
import { useApi } from "@/lib/useApi";
import { SecurityJobButton } from "@/components/security/SecurityJobButton";
import {
  CODE_REFRESH_PATH,
  CODE_RULES_IMPORT_PATH,
  CODE_RULES_PATH,
  isAbsPath,
  twinError,
  type CodeRulesImported,
  type CodeRulesList,
} from "@/lib/securityTwins";

// CodeRulePackCard - the Code rules section's rule pack: the web twins of
// `observer security code rules list`, `code rules import DIR` and `code
// refresh` (T18.3). The list is the pack in use and its rules; refresh
// fetches the signed pack and engine pins now (a job); import installs a
// signed pack from a folder on this machine, the person's call (guard rule
// R-165). The route answers 404 unless security.scan.opengrep is selected,
// so the card hides then.
//
// Working surface: calm register, zero delight elements.

export function CodeRulePackCard() {
  const rules = useApi<CodeRulesList>(CODE_RULES_PATH);
  const [showRules, setShowRules] = useState(false);
  const [dir, setDir] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const pack = rules.data;
  if (!pack?.rules) return null;

  async function importPack() {
    if (!isAbsPath(dir)) {
      setNote({ ok: false, text: "Enter the folder's full path." });
      return;
    }
    setBusy(true);
    setNote(null);
    try {
      const r = await postTwin<CodeRulesImported>(CODE_RULES_IMPORT_PATH, { dir: dir.trim() });
      setNote({ ok: true, text: `Installed ${r.installed_id} ${r.installed_version}. In use: ${r.in_use_id} ${r.in_use_version} (${r.in_use_source}).${r.note ? ` ${r.note}` : ""}` });
      rules.reload();
    } catch (e: unknown) {
      setNote({ ok: false, text: twinError(e) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Rule pack" sub={`${pack.id} ${pack.version} (${pack.source}), licence ${pack.licence}`}>
      <div className="space-y-4 text-[12.5px]" data-testid="code-rule-pack">
        {pack.note && <p className="m-0 text-warn">{pack.note}</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="ghost" onClick={() => setShowRules((v) => !v)}>
            {showRules ? "Hide rules" : `Show ${pack.rules.length} rules`}
          </Button>
        </div>
        {showRules && (
          <div className="max-h-72 overflow-auto rounded border border-line-2">
            <table className="w-full text-left text-[12px]">
              <thead className="text-fg-3">
                <tr>
                  <th className="px-2 py-1 font-medium">Rule</th>
                  <th className="px-2 py-1 font-medium">Severity</th>
                  <th className="px-2 py-1 font-medium">CWE</th>
                  <th className="px-2 py-1 font-medium">Languages</th>
                  <th className="px-2 py-1 font-medium" title="Labelled by two independent AI reviewers on public code. Not measured means no labelled result yet.">Precision</th>
                  <th className="px-2 py-1 font-medium" title="The rule's own small vulnerable samples and safe look-alikes, run through the engine. This shows the rule can fire; it is not a precision figure.">Own samples</th>
                </tr>
              </thead>
              <tbody>
                {pack.rules.map((r) => (
                  <tr key={r.id} className="border-t border-line-1">
                    <td className="px-2 py-1 font-mono">{r.id}</td>
                    <td className="px-2 py-1">{r.severity}</td>
                    <td className="px-2 py-1">{r.cwe}</td>
                    <td className="px-2 py-1">{(r.languages ?? []).join(", ")}</td>
                    <td className="px-2 py-1 text-fg-3">{r.precision}</td>
                    <td className="px-2 py-1 text-fg-3">{r.samples}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="space-y-1">
          <p className="m-0 text-fg-2">Fetch the signed rule pack and engine pins now.</p>
          <SecurityJobButton label="Refresh now" path={CODE_REFRESH_PATH} onDone={() => rules.reload()} testId="code-refresh" />
        </div>
        <div className="space-y-2">
          <Input
            label="Import a signed pack"
            help="The folder holds the signed rule pack: its manifest and its bundle. A newer verified pack replaces the one in use."
            mono
            placeholder="/path/to/folder"
            value={dir}
            onChange={(e) => setDir(e.target.value)}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => void importPack()}>
              {busy ? "Importing..." : "Import"}
            </Button>
            {note && <span className={note.ok ? "text-fg-2" : "text-danger"}>{note.text}</span>}
          </div>
        </div>
      </div>
    </Card>
  );
}
