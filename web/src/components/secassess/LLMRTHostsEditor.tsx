import { useState } from "react";
import { Button, Textarea } from "@/components/primitives";
import { codeSecurityHostsDraft, LLMRT_HOSTS_MAX_ENTRIES } from "@/lib/codeSecuritySettings";

// LLMRTHostsEditor - the editor of the LLM red team's list of hosts the
// developer says are their own app (the Code security card's row
// "Hosts you say are your own app"). The rest of the card is pickers over closed
// lists; a host cannot be picked, it has to be written, so this row is a text
// area with one host on each line and a Save button. The list is held to the
// rules the configuration file holds it to (lib/codeSecuritySettings:
// codeSecurityHostsProblem, one table of cases shared with the Go side), the
// problem is said in words that never repeat an entry, and a list with a problem
// cannot be saved. Without this editor the one way to reach a host of your own
// was to edit the configuration file by hand, so a dashboard-only developer
// could not use a gateway on their own host at all. It is made of the shared
// design system's own Textarea and Button.

export function LLMRTHostsEditor({
  label,
  help,
  current,
  disabled,
  title,
  onSave,
  testId,
}: {
  label: string;
  help: string;
  /** The list the daemon holds now. */
  current: readonly string[];
  /** The row cannot be edited (read-only, or the daemon's config has not loaded). */
  disabled?: boolean;
  title?: string;
  /** Writes the list; rejects with the daemon's own words when it is refused. */
  onSave: (hosts: string[]) => Promise<void>;
  testId?: string;
}) {
  // The draft is what is typed; null means nothing typed, so the box shows the list the daemon holds (and follows it when it changes).
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const { text, hosts, dirty, problem, canSave } = codeSecurityHostsDraft(current, draft);

  async function save() {
    if (!canSave) return;
    setBusy(true);
    setErr(null);
    try {
      await onSave(hosts);
      setDraft(null);
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-1.5">
      <Textarea
        label={label}
        help={help}
        error={problem || undefined}
        mono
        rows={Math.min(8, Math.max(3, hosts.length + 1))}
        placeholder={"gateway.example.org\nmy-app.example.org:8443"}
        spellCheck={false}
        autoCapitalize="none"
        autoCorrect="off"
        value={text}
        disabled={disabled || busy}
        title={title}
        onChange={(e) => setDraft(e.target.value)}
        data-testid={testId}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="secondary"
          disabled={disabled || busy || !canSave}
          onClick={() => void save()}
          data-testid={testId ? `${testId}-save` : undefined}
        >
          {busy ? "Saving" : "Save hosts"}
        </Button>
        {dirty && !busy && (
          <Button size="sm" variant="ghost" onClick={() => setDraft(null)} data-testid={testId ? `${testId}-reset` : undefined}>
            Undo
          </Button>
        )}
        <span className="text-[11px] text-fg-3" data-testid={testId ? `${testId}-count` : undefined}>
          {hosts.length === 0 ? "No hosts: a run may send only to this machine and your organization's address." : `${hosts.length} of ${LLMRT_HOSTS_MAX_ENTRIES} hosts.`}
        </span>
      </div>
      {err && (
        <p className="m-0 text-danger" role="alert">
          {err}
        </p>
      )}
    </div>
  );
}
