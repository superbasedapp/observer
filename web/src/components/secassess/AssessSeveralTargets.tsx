import { useEffect, useMemo, useState } from "react";
import { Plus, X } from "lucide-react";
import { Button, Input, Pill, Select } from "@/components/primitives";
import {
  ASSESS_NONE,
  ASSESS_SEVERAL_BETA,
  ASSESS_SEVERAL_BETA_WORDS,
  assessSeveralAddOutcome,
  assessSeveralDirty,
  assessSeveralRowsOf,
  assessStartChoice,
  type AssessKind,
  type AssessMoreAddress,
  type AssessStart,
} from "@/lib/secAssess";

// AssessSeveralTargets is the several-addresses part of a pen test's plan (lane
// A7, beta): the person names the main address, and adds up to the kind's own
// limit of further local addresses of the same project (a front end, an API, an
// admin app), each with a name and a start choice. Every address is shown by its
// name here, in the confirmation under it, in the task and in the findings.
//
// The limit and the reason for it come from the server (`kind.max_targets`,
// `kind.max_targets_why`), never from a number written here. A person who tries
// to add one more than the limit is told why at that press. What is typed is
// kept as a draft and used with "Use these addresses", like the scope and the
// start command: the plan is read again for it, and the button of the dialog
// waits for it (onDirty), so an address typed and not used is never silently
// left out of the task. The main address is typed in the dialog's own field
// above this part; with further addresses on the form that one press takes it
// too (onApply), so all the addresses go in force together and the main address
// needs no button of its own.

export function AssessSeveralTargets({
  kind,
  start,
  name,
  more,
  main,
  locked,
  onApply,
  onClearMain,
  onDirty,
  onRows,
}: {
  kind: Pick<AssessKind, "max_targets" | "max_targets_why">;
  /** The plan's start choices (the commands read from the project); absent when none were read. */
  start: AssessStart | undefined;
  /** The applied name of the main address ("" takes "address 1"). */
  name: string;
  /** The applied further addresses. */
  more: AssessMoreAddress[];
  /** The main address as typed in its field and as in force. With further addresses on the form a difference counts as typed and not used. */
  main?: { typed: string; applied: string };
  locked: boolean;
  /** Use the typed name, the main address and the further addresses: the plan is read again for them. Answers false when it could not (the main address is empty), and then nothing changes here. */
  onApply: (name: string, more: AssessMoreAddress[]) => boolean | void;
  /** Put the main address field back to what is in force (Clear what I typed). */
  onClearMain?: () => void;
  /** Whether what is typed differs from what is in force (the dialog's button waits while it does). */
  onDirty: (dirty: boolean) => void;
  /** How many further addresses the form holds, so the dialog can leave out the main address's own button while there are any. */
  onRows?: (n: number) => void;
}) {
  const max = kind.max_targets && kind.max_targets > 0 ? kind.max_targets : 3;
  const [nameDraft, setNameDraft] = useState(name);
  const [rows, setRows] = useState<AssessMoreAddress[]>(more.length > 0 ? more : []);
  const [showWhy, setShowWhy] = useState(false);
  // The main address counts only while the form holds further addresses; alone it has its own button in the dialog.
  const severalOnForm = rows.length > 0 || more.length > 0;
  const dirty = assessSeveralDirty(
    { name: nameDraft, more: rows, main: severalOnForm ? main?.typed : undefined },
    { name, more, main: severalOnForm ? main?.applied : undefined },
  );
  useEffect(() => onDirty(dirty), [dirty, onDirty]);
  useEffect(() => () => onDirty(false), [onDirty]);
  useEffect(() => onRows?.(rows.length), [rows.length, onRows]);
  useEffect(() => () => onRows?.(0), [onRows]);

  const plans = start?.plans ?? [];
  const known = useMemo(() => new Set(["", ASSESS_NONE, ...plans.map((p) => assessStartChoice(p))]), [plans]);
  const count = 1 + rows.length;

  function add() {
    if (assessSeveralAddOutcome(count, kind.max_targets) === "limit") {
      // The reason for the limit is said where the person tries to go past it.
      setShowWhy(true);
      return;
    }
    setRows((r) => [...r, { name: "", url: "", start: "" }]);
  }
  function edit(i: number, patch: Partial<AssessMoreAddress>) {
    setRows((r) => r.map((x, j) => (j === i ? { ...x, ...patch } : x)));
  }
  function remove(i: number) {
    setRows((r) => r.filter((_, j) => j !== i));
    setShowWhy(false);
  }
  function use() {
    const next = assessSeveralRowsOf(rows);
    setShowWhy(false);
    if (onApply(nameDraft.trim(), next) === false) return;
    setRows(next);
    setNameDraft(nameDraft.trim());
  }
  function clear() {
    setRows(more);
    setNameDraft(name);
    setShowWhy(false);
    onClearMain?.();
  }

  return (
    <section aria-labelledby="assess-several-h" className="space-y-2 rounded-2 border border-line-2 px-2.5 py-2" data-testid="assess-several">
      <div className="flex flex-wrap items-center gap-2">
        <h3 id="assess-several-h" className="m-0 text-[12px] font-medium text-fg-2">
          More than one address
        </h3>
        <span data-testid="assess-several-beta">
          <Pill variant="warn" case="none">
            {ASSESS_SEVERAL_BETA}
          </Pill>
        </span>
        <span className="text-[11.5px] text-fg-3" data-testid="assess-several-count">{`${count} of ${max} addresses`}</span>
      </div>
      <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-several-beta-words">
        {ASSESS_SEVERAL_BETA_WORDS}
      </p>
      <p className="m-0 text-[11.5px] text-fg-3">
        A web front end, its API and an admin app of one project can be tested in one run. Name each address; you confirm them all by name below.
      </p>

      <Input
        label="Name of the address above"
        placeholder="address 1"
        value={nameDraft}
        maxLength={24}
        disabled={locked}
        onChange={(e) => setNameDraft(e.target.value)}
        help="Letters, digits, spaces, dots, dashes and underscores. Empty takes the default."
        data-testid="assess-several-name-0"
      />

      {rows.map((r, i) => (
        <div key={i} className="space-y-1.5 rounded-2 border border-line-2 px-2.5 py-2" data-testid={`assess-several-row-${i + 1}`}>
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 basis-32">
              <Input
                label={`Name of address ${i + 2}`}
                placeholder={`address ${i + 2}`}
                value={r.name}
                maxLength={24}
                disabled={locked}
                onChange={(e) => edit(i, { name: e.target.value })}
                data-testid={`assess-several-name-${i + 1}`}
              />
            </div>
            <div className="min-w-0 flex-1 basis-56">
              <Input
                mono
                label={`Address ${i + 2}`}
                placeholder="http://localhost:4000/"
                value={r.url}
                disabled={locked}
                onChange={(e) => edit(i, { url: e.target.value })}
                help="Loopback only, with its own port."
                data-testid={`assess-several-url-${i + 1}`}
              />
            </div>
            <Button size="sm" variant="ghost" iconLeft={X} disabled={locked} onClick={() => remove(i)} aria-label={`Remove address ${i + 2}`} data-testid={`assess-several-remove-${i + 1}`}>
              Remove
            </Button>
          </div>
          <Select
            label={`How address ${i + 2} starts`}
            value={known.has(r.start ?? "") ? (r.start ?? "") : ""}
            disabled={locked}
            onChange={(e) => edit(i, { start: e.target.value })}
            data-testid={`assess-several-start-${i + 1}`}
          >
            <option value="">Let Observer pick the command that listens on its port</option>
            {plans.map((p) => (
              <option key={assessStartChoice(p)} value={assessStartChoice(p)}>
                {p.command}
              </option>
            ))}
            <option value={ASSESS_NONE}>No start command (I start it myself)</option>
          </Select>
          <Input
            mono
            label="Or a start command of your own"
            placeholder="python3 server.py --port 4000"
            value={known.has(r.start ?? "") ? "" : (r.start ?? "")}
            disabled={locked}
            onChange={(e) => edit(i, { start: e.target.value })}
            data-testid={`assess-several-start-text-${i + 1}`}
          />
        </div>
      ))}

      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" iconLeft={Plus} disabled={locked} onClick={add} data-testid="assess-several-add">
          Add another address
        </Button>
        <Button size="sm" variant="secondary" disabled={locked || !dirty} onClick={use} data-testid="assess-several-use">
          Use these addresses
        </Button>
        {dirty && (
          <Button size="sm" variant="ghost" disabled={locked} onClick={clear} data-testid="assess-several-clear">
            Clear what I typed
          </Button>
        )}
      </div>
      {showWhy && kind.max_targets_why && (
        <p role="status" className="m-0 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-1.5 text-[11.5px] text-fg-1" data-testid="assess-several-limit">
          {kind.max_targets_why}
        </p>
      )}
    </section>
  );
}
