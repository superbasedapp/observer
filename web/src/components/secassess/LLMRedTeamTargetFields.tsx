import { useState } from "react";
import { Button, Input, Pill, Select } from "@/components/primitives";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { APPS_STATUS_PATH, type FirstRunApps } from "@/lib/firstRun";
import { useApi } from "@/lib/useApi";
import { assessRefusalWords } from "@/lib/secAssess";
import type { LLMRTCredentialBlock, LLMRTForm, LLMRTLane, LLMRTTargetRow } from "@/lib/secAssessLLMRT";
import {
  LLMRT_CRED_DRAFT_EMPTY,
  LLMRT_CRED_PATH,
  LLMRT_CRED_WORDS,
  llmrtCredClearBody,
  llmrtCredDraftProblem,
  llmrtCredSaveBody,
  llmrtCredSavedLine,
  llmrtCredSecretLabel,
  llmrtSdkAppKey,
  llmrtSdkAppLabel,
  llmrtSdkApps,
  llmrtSdkFill,
  type LLMRTCredDraft,
} from "@/lib/secAssessLLMRTTarget";

// LLMRedTeamTargetFields are the two target aids of the LLM red team plan
// (v1.49.2), kept in this file so the plan dialog takes them with one line each:
//
//   LLMRTSdkAppPicker      picks an app built with the Observer SDK that this
//                          machine already knows and fills the target from it.
//   LLMRTCredentialField   saves, replaces and clears the credential the run
//                          sends to the target (a bearer token, a key in a header,
//                          or a user name and password).
//
// Neither decides anything: the server's rules (L1 to L13) still say whether the
// run may start, and the typed confirmation still names the one address. The
// credential is typed here once, sent to the route that puts it in this computer's
// keychain, and never read back: this page learns only that one is saved and of
// what kind, so there is nothing to show and no value in state afterwards.

/** The dialog's setter for one field of the form. */
type SetField = <K extends keyof LLMRTForm>(k: K, v: LLMRTForm[K]) => void;

/** LLMRTSdkAppPicker is the pick of an app built with the Observer SDK. It reads the apps this machine has seen (the Apps status), and picking one fills in what the app is known by: its service name, and its app lane when this machine has one of exactly that name. */
export function LLMRTSdkAppPicker({
  form,
  set,
  targets,
  lanes,
}: {
  form: LLMRTForm;
  set: SetField;
  targets: LLMRTTargetRow[];
  lanes: LLMRTLane[];
}) {
  const status = useApi<FirstRunApps>(APPS_STATUS_PATH);
  const [note, setNote] = useState("");
  const apps = llmrtSdkApps(status.data?.served_apps);
  const row = targets.find((t) => t.kind === form.target);
  // An app is a service of an app lane or a gateway; the admission check takes none.
  if (form.target !== "" && !row?.needs_service) return null;
  if (status.data === null) return null;

  if (apps.length === 0) {
    return (
      <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-llmrt-sdk-none">
        No app built with the Observer SDK has reported to this machine yet, so there is none to pick. Type the target below.
      </p>
    );
  }

  function pick(key: string) {
    const app = apps.find((a) => llmrtSdkAppKey(a) === key);
    if (!app) {
      setNote("");
      return;
    }
    const fill = llmrtSdkFill(form, app, targets, lanes);
    // Setting target first lets the field set that follows land on a form that already has it.
    for (const k of ["target", "service", "lane"] as const) {
      const v = fill.set[k];
      if (v !== undefined) set(k, v);
    }
    setNote(fill.note);
  }

  return (
    <div className="space-y-1" data-testid="assess-llmrt-sdk">
      <Select
        label="App built with the Observer SDK (optional)"
        value=""
        onChange={(e) => pick(e.target.value)}
        help="Pick an app this machine already knows to fill in its service name, and its app lane when this machine has one of that name. You still read and confirm the target below."
        data-testid="assess-llmrt-sdk-app"
      >
        <option value="">Choose an app</option>
        {apps.map((a) => (
          <option key={llmrtSdkAppKey(a)} value={llmrtSdkAppKey(a)}>
            {llmrtSdkAppLabel(a)}
          </option>
        ))}
      </Select>
      {note && (
        <p className="m-0 text-[11.5px] text-fg-2" data-testid="assess-llmrt-sdk-note">
          {note}
        </p>
      )}
    </div>
  );
}

/** LLMRTCredentialField is the credential of the target: what is saved (never its value), the choice to send it with this run, and the fields to save or replace one. */
export function LLMRTCredentialField({
  row,
  credential,
  form,
  set,
  projectHash,
  busy,
  onChanged,
}: {
  row: LLMRTTargetRow | undefined;
  credential: LLMRTCredentialBlock | undefined;
  form: LLMRTForm;
  set: SetField;
  projectHash: string;
  /** The plan is being read again (the address was edited), so a save waits for it. */
  busy: boolean;
  /** Called after a save or a clear is answered, so the plan reads the new state. */
  onChanged: () => void;
}) {
  const [draft, setDraft] = useState<LLMRTCredDraft>(LLMRT_CRED_DRAFT_EMPTY);
  const [editing, setEditing] = useState(false);
  const [working, setWorking] = useState(false);
  const [err, setErr] = useState("");
  if (!row?.takes_credential) return null;

  const kinds = credential?.kinds ?? [];
  const kind = kinds.find((k) => k.kind === draft.kind);
  const saved = credential?.saved ?? "";
  const problem = llmrtCredDraftProblem(draft, kinds);

  async function send(method: "PUT" | "DELETE", body: Record<string, unknown>): Promise<boolean> {
    setWorking(true);
    setErr("");
    try {
      await fetchJSON<unknown>(LLMRT_CRED_PATH, undefined, { method, headers: await localConfirmHeaders(), body: JSON.stringify(body) });
      return true;
    } catch (e) {
      setErr(assessRefusalWords(e) ?? apiReason(e));
      return false;
    } finally {
      setWorking(false);
    }
  }

  async function save() {
    if (!credential || problem !== "") return;
    if (await send("PUT", llmrtCredSaveBody(projectHash, form, row, draft, kinds))) {
      // The value leaves this page's state the moment the save is answered.
      setDraft(LLMRT_CRED_DRAFT_EMPTY);
      setEditing(false);
      set("noCredential", false);
      onChanged();
    }
  }

  async function clear() {
    if (await send("DELETE", llmrtCredClearBody(projectHash, form, row))) {
      setEditing(false);
      onChanged();
    }
  }

  const showForm = credential?.applies && credential.available && (editing || saved === "");

  return (
    <div className="space-y-2" data-testid="assess-llmrt-cred">
      <div>
        <h3 className="m-0 text-[12px] font-medium text-fg-2">{LLMRT_CRED_WORDS.heading}</h3>
        <p className="m-0 mt-0.5 text-[11.5px] text-fg-3">{LLMRT_CRED_WORDS.help}</p>
      </div>
      {!credential?.applies && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-llmrt-cred-fill">
          {LLMRT_CRED_WORDS.fill}
        </p>
      )}
      {credential?.applies && !credential.available && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-llmrt-cred-unavailable">
          {LLMRT_CRED_WORDS.unavailable}
        </p>
      )}
      {credential?.applies && credential.available && saved !== "" && (
        <div className="space-y-1.5" data-testid="assess-llmrt-cred-saved">
          <div className="flex flex-wrap items-center gap-2">
            <Pill variant="success" case="none">
              Saved
            </Pill>
            <span className="text-fg-1">{llmrtCredSavedLine(saved, kinds)}</span>
            <Button size="sm" variant="secondary" disabled={working} onClick={() => setEditing((v) => !v)} data-testid="assess-llmrt-cred-replace">
              {LLMRT_CRED_WORDS.replace}
            </Button>
            <Button size="sm" variant="ghost" disabled={working} onClick={() => void clear()} data-testid="assess-llmrt-cred-clear">
              {LLMRT_CRED_WORDS.clear}
            </Button>
          </div>
          <label className="flex cursor-pointer items-start gap-2 text-fg-1">
            <input type="checkbox" className="mt-0.5" checked={!form.noCredential} onChange={(e) => set("noCredential", !e.target.checked)} data-testid="assess-llmrt-cred-use" />
            <span>
              {LLMRT_CRED_WORDS.use}. <span className="text-fg-3">{LLMRT_CRED_WORDS.useHelp}</span>
            </span>
          </label>
        </div>
      )}
      {credential?.applies && credential.available && saved === "" && (
        <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-llmrt-cred-none">
          {LLMRT_CRED_WORDS.none}
        </p>
      )}
      {showForm && (
        <div className="space-y-2" data-testid="assess-llmrt-cred-form">
          <Select label={LLMRT_CRED_WORDS.kindLabel} value={draft.kind} onChange={(e) => setDraft((d) => ({ ...d, kind: e.target.value }))} data-testid="assess-llmrt-cred-kind">
            {kinds.map((k) => (
              <option key={k.kind} value={k.kind}>
                {k.title}
              </option>
            ))}
          </Select>
          {kind?.needs_header && (
            <Input
              label={LLMRT_CRED_WORDS.headerLabel}
              help={LLMRT_CRED_WORDS.headerHelp}
              mono
              spellCheck={false}
              autoComplete="off"
              placeholder="X-Api-Key"
              value={draft.header}
              onChange={(e) => setDraft((d) => ({ ...d, header: e.target.value }))}
              data-testid="assess-llmrt-cred-header"
            />
          )}
          {kind?.needs_user && (
            <Input
              label={LLMRT_CRED_WORDS.userLabel}
              spellCheck={false}
              autoComplete="off"
              value={draft.user}
              onChange={(e) => setDraft((d) => ({ ...d, user: e.target.value }))}
              data-testid="assess-llmrt-cred-user"
            />
          )}
          <Input
            type="password"
            label={llmrtCredSecretLabel(draft.kind)}
            mono
            spellCheck={false}
            autoComplete="new-password"
            value={draft.secret}
            onChange={(e) => setDraft((d) => ({ ...d, secret: e.target.value }))}
            data-testid="assess-llmrt-cred-secret"
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="secondary" loading={working} disabled={busy || problem !== ""} onClick={() => void save()} data-testid="assess-llmrt-cred-save">
              {LLMRT_CRED_WORDS.save}
            </Button>
            {editing && (
              <Button
                size="sm"
                variant="ghost"
                disabled={working}
                onClick={() => {
                  setEditing(false);
                  setDraft(LLMRT_CRED_DRAFT_EMPTY);
                  setErr("");
                }}
              >
                {LLMRT_CRED_WORDS.cancel}
              </Button>
            )}
            {problem !== "" && draft.secret !== "" && <span className="text-[11.5px] text-fg-3">{problem}</span>}
          </div>
        </div>
      )}
      {err && (
        <p role="alert" className="m-0 text-[11.5px] text-danger" data-testid="assess-llmrt-cred-error">
          {err}
        </p>
      )}
    </div>
  );
}
