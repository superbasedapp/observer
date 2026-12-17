import { useState } from "react";
import { Button, Input, Select } from "@/components/primitives";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import { assessRefusalCode, assessRefusalWords } from "@/lib/secAssess";
import { fixKeyOf, fixRowOf } from "@/lib/secAssessFixes";
import {
  apiAccountsHelp,
  apiTokenGoes,
  API_ACCOUNTS_PATH,
  API_ACCOUNT_DRAFT_EMPTY,
  API_ACCOUNT_KINDS,
  apiAccountClearBody,
  apiAccountLine,
  apiAccountProblem,
  apiAccountSaveBody,
  type ApiAccountDraft,
  type ApiAccountRow,
  type ApiRefusal,
} from "@/lib/secAssessApi";
import { AssessReasonFix, type FixButtons } from "./AssessReasonFix";
import { SubHeading } from "./modelParts";

// AssessApiAccounts is the accounts part of the API access test's plan: two test
// accounts and an optional admin. A token or key is pasted once, goes straight to
// the keychain through its own route and is never shown again: the field is
// emptied the moment the save is answered, and a saved account reads as its label
// and kind with the words for where it is kept (the system keychain, or the owner-only file where there is none). The page never holds a
// token anywhere else (not in the plan, the launch body, the URL or the run).

/** One account slot: its saved line with Replace and Remove, or the form to add it. */
function AccountSlot({ project, row, home, onChanged }: { project: string; row: ApiAccountRow; home?: string; onChanged: () => void }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<ApiAccountDraft>(API_ACCOUNT_DRAFT_EMPTY);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [errFix, setErrFix] = useState("");
  const open = editing || !row.saved;
  const problem = apiAccountProblem(draft);

  function change(patch: Partial<ApiAccountDraft>) {
    setDraft((d) => ({ ...d, ...patch }));
    setErr("");
  }

  async function save() {
    setBusy(true);
    setErr("");
    setErrFix("");
    try {
      await fetchJSON<unknown>(API_ACCOUNTS_PATH, undefined, {
        method: "PUT",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(apiAccountSaveBody(project, row.slot, draft)),
      });
      // The value is gone from this page as soon as the keychain has it.
      setDraft(API_ACCOUNT_DRAFT_EMPTY);
      setEditing(false);
      onChanged();
    } catch (e) {
      setErr(assessRefusalWords(e) ?? apiReason(e));
      const key = fixKeyOf("api", assessRefusalCode(e));
      setErrFix(fixRowOf(key) ? key : "");
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    setErr("");
    setErrFix("");
    try {
      await fetchJSON<unknown>(API_ACCOUNTS_PATH, undefined, { method: "DELETE", headers: await localConfirmHeaders(), body: JSON.stringify(apiAccountClearBody(project, row.slot)) });
      setDraft(API_ACCOUNT_DRAFT_EMPTY);
      setEditing(false);
      onChanged();
    } catch (e) {
      setErr(assessRefusalWords(e) ?? apiReason(e));
      const key = fixKeyOf("api", assessRefusalCode(e));
      setErrFix(fixRowOf(key) ? key : "");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-1.5 rounded-2 border border-line px-2.5 py-2" data-testid={`assess-api-account-${row.slot}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="font-medium text-fg-1">{row.title}</span>
        {row.saved && !editing && (
          <span className="flex gap-1.5">
            <Button size="sm" variant="secondary" disabled={busy} onClick={() => setEditing(true)} data-testid={`assess-api-account-${row.slot}-replace`}>
              Replace
            </Button>
            <Button size="sm" variant="ghost" loading={busy} onClick={() => void remove()} data-testid={`assess-api-account-${row.slot}-remove`}>
              Remove
            </Button>
          </span>
        )}
      </div>
      <p className="m-0 text-[11.5px] text-fg-3">{row.need}</p>
      {row.saved && !editing && (
        <p className="m-0 text-fg-2" data-testid={`assess-api-account-${row.slot}-saved`}>
          {apiAccountLine(row)}
        </p>
      )}
      {open && (
        <div className="space-y-2 pt-1">
          <Input label="Label" value={draft.label} placeholder="alice" onChange={(e) => change({ label: e.target.value })} autoComplete="off" help="A short name for this account. It is the only thing a run record keeps." data-testid={`assess-api-account-${row.slot}-label`} />
          <Select label="How the app takes it" value={draft.kind} onChange={(e) => change({ kind: e.target.value as ApiAccountDraft["kind"] })} data-testid={`assess-api-account-${row.slot}-kind`}>
            {API_ACCOUNT_KINDS.map((k) => (
              <option key={k.id} value={k.id}>
                {k.title}
              </option>
            ))}
          </Select>
          {draft.kind === "header" && <Input label="Header name" mono value={draft.header} placeholder="X-Api-Key" onChange={(e) => change({ header: e.target.value })} autoComplete="off" data-testid={`assess-api-account-${row.slot}-header`} />}
          <Input
            label="Token or key"
            type="password"
            mono
            value={draft.token}
            onChange={(e) => change({ token: e.target.value })}
            autoComplete="new-password"
            spellCheck={false}
            help={`${apiTokenGoes(home)}. It is never shown again.`}
            data-testid={`assess-api-account-${row.slot}-token`}
          />
          {err !== "" && (
            <p role="alert" className="m-0 text-danger" data-testid={`assess-api-account-${row.slot}-error`}>
              {err}
            </p>
          )}
          {err !== "" && errFix !== "" && <AssessReasonFix fix={errFix} />}
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="primary" loading={busy} disabled={problem !== ""} onClick={() => void save()} data-testid={`assess-api-account-${row.slot}-save`}>
              {row.saved ? "Replace account" : "Save account"}
            </Button>
            {editing && (
              <Button
                size="sm"
                variant="ghost"
                disabled={busy}
                onClick={() => {
                  setDraft(API_ACCOUNT_DRAFT_EMPTY);
                  setEditing(false);
                  setErr("");
                }}
              >
                Cancel
              </Button>
            )}
            {problem !== "" && (draft.label !== "" || draft.token !== "") && <span className="text-[11.5px] text-fg-3">{problem}</span>}
          </div>
        </div>
      )}
      {!open && err !== "" && (
        <p role="alert" className="m-0 text-danger">
          {err}
        </p>
      )}
      {!open && err !== "" && errFix !== "" && <AssessReasonFix fix={errFix} />}
    </div>
  );
}

/**
 * AssessApiAccounts lists the three account slots of a project. `onChanged` rereads the plan after a save or a removal.
 * `refusal` is why the saved accounts cannot be used (accounts a and b hold the same token), said beside them with what to do.
 */
export function AssessApiAccounts({
  project,
  rows,
  home,
  onChanged,
  refusal,
  buttons,
}: {
  project: string;
  rows: ApiAccountRow[];
  /** Where a token saved now will be kept (the plan's token_home). */
  home?: string;
  onChanged: () => void;
  refusal?: ApiRefusal;
  buttons?: FixButtons;
}) {
  return (
    <section className="space-y-2" data-testid="assess-api-accounts">
      <SubHeading>Test accounts</SubHeading>
      <p className="m-0 text-fg-3">{apiAccountsHelp(home)}</p>
      {refusal && (
        <div className="space-y-1" data-testid="assess-api-accounts-refusal">
          <p role="alert" className="m-0 text-danger">
            {refusal.words}
          </p>
          {fixRowOf(fixKeyOf("api", refusal.code)) && <AssessReasonFix fix={fixKeyOf("api", refusal.code)} buttons={buttons} />}
        </div>
      )}
      {rows.map((r) => (
        <AccountSlot key={`${project}-${r.slot}`} project={project} row={r} home={home} onChanged={onChanged} />
      ))}
    </section>
  );
}
