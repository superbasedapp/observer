// Deletions (the staff console's twins of `observer-cloud deletions status`,
// `deletions dry-run` and `deletions resume`; routes GET /staff/api/deletions,
// GET /staff/api/orgs/{id}/deletion/dry-run and POST
// /staff/api/deletions/{id}/resume). Every role reads the queue and an org
// deletion's dry run (what the driver would do now; it writes nothing). ops
// and admin resume a blocked request once its reason is fixed, through
// ChangeDialog (a reason, "I have checked", a fresh passkey); the server logs
// it in staff_actions and the driver acts at its next pass.

import { useState } from "react";
import { PlayCircle, SearchCheck, Trash2 } from "lucide-react";
import { Callout } from "@shared/primitives/Callout";
import { Card } from "@shared/primitives/Card";
import { DefinitionList, DefinitionRow } from "@shared/primitives/DefinitionList";
import { EmptyState } from "@shared/primitives/EmptyState";
import { ErrorState } from "@shared/primitives/ErrorState";
import { Modal } from "@shared/primitives/Modal";
import { PageHeader } from "@shared/primitives/PageHeader";
import { Pill } from "@shared/primitives/Pill";
import { RowActions, type RowAction } from "@shared/primitives/RowActions";
import { TableSkeleton } from "@shared/primitives/Skeleton";
import { Table } from "@shared/primitives/Table";
import { Toggle } from "@shared/primitives/Toggle";
import { getDeletionDryRun, listDeletions, resumeDeletion, type DeletionDryRun, type StaffDeletion } from "../api";
import { ChangeDialog } from "../components/ChangeDialog";
import { blockReason, canResume, coolingOffText, deletionSummary, hasDryRun, isOpen, offersSkipWait } from "../lib/deletions";
import { formatTime, orgStatusTone, shortId } from "../lib/model";
import { invalidateStaff, useStaff, useStaffQuery } from "../session";

const DELETIONS_KEY = "staff:deletions";

export function Deletions() {
  const staff = useStaff();
  const on = staff.feature("deletion_queue");
  const [showDone, setShowDone] = useState(false);
  const [dryRun, setDryRun] = useState<StaffDeletion | null>(null);
  const [resuming, setResuming] = useState<StaffDeletion | null>(null);
  const q = useStaffQuery(on ? DELETIONS_KEY : null, listDeletions, []);
  const rows = q.data?.deletions ?? [];
  const shown = showDone ? rows : rows.filter(isOpen);
  const canWrite = staff.feature("deletion_resume") && staff.may("deletions.resume");
  const canDryRun = staff.feature("deletion_dry_run");

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        title="Deletions"
        icon={Trash2}
        sub="Org deletions and account deletion follow-ups: ids, steps and reasons only. A blocked request waits for staff."
      />
      {!on ? (
        <EmptyState variant="inline" title="Deletions are not available on this console" body="Their route is not mounted on this staff server." />
      ) : (
        <>
          {!canWrite && (
            <Callout tone="info" title="Read only">
              Your role ({staff.me.role}) can read the queue and dry runs. ops and admin resume a blocked deletion.
            </Callout>
          )}
          <Card
            title="Queue"
            sub={q.data ? deletionSummary(rows) : undefined}
            actions={<Toggle on={showDone} onChange={setShowDone} label="Show finished" />}
          >
            {q.error && !q.data ? (
              <ErrorState variant="inline" title="Could not load the deletions" error={q.error} onRetry={q.reload} />
            ) : !q.data ? (
              <TableSkeleton />
            ) : shown.length === 0 ? (
              <EmptyState variant="inline" title={showDone ? "No deletions" : "No open deletions"} />
            ) : (
              <DeletionTable rows={shown} canWrite={canWrite} canDryRun={canDryRun} onDryRun={setDryRun} onResume={setResuming} />
            )}
          </Card>
        </>
      )}
      {dryRun?.org_id && <DryRunModal orgId={dryRun.org_id} onClose={() => setDryRun(null)} />}
      {resuming && (
        <ResumeDialog
          row={resuming}
          onClose={() => setResuming(null)}
          onDone={() => {
            setResuming(null);
            invalidateStaff(DELETIONS_KEY);
          }}
        />
      )}
    </div>
  );
}

/** DeletionTable lists the queue (rendered by tests). */
export function DeletionTable(p: {
  rows: StaffDeletion[];
  canWrite: boolean;
  canDryRun: boolean;
  onDryRun: (d: StaffDeletion) => void;
  onResume: (d: StaffDeletion) => void;
}) {
  return (
    <Table
      padded
      minWidth={900}
      head={
        <tr>
          <th>Kind</th>
          <th>Request</th>
          <th>Org</th>
          <th>Step</th>
          <th>State</th>
          <th>Updated</th>
          <th />
        </tr>
      }
    >
      {p.rows.map((d) => {
        const actions: RowAction[] = [];
        if (p.canDryRun && hasDryRun(d)) {
          actions.push({ id: "dry-run", label: "Dry run", icon: SearchCheck, confirm: false, onSelect: () => p.onDryRun(d) });
        }
        if (p.canWrite && canResume(d)) {
          actions.push({ id: "resume", label: "Resume", icon: PlayCircle, confirm: false, onSelect: () => p.onResume(d) });
        }
        const reason = blockReason(d.blocked_reason);
        return (
          <tr key={d.request_id}>
            <td className="whitespace-nowrap">{d.kind === "org" ? "Org" : "Account"}</td>
            <td className="font-mono text-[11px]" title={d.request_id}>
              {shortId(d.request_id)}
            </td>
            <td className="font-mono text-[11px]" title={d.org_id}>
              {d.org_id ? shortId(d.org_id) : "-"}
            </td>
            <td className="whitespace-nowrap font-mono text-[11px]">{d.step}</td>
            <td className="max-w-[300px]">
              <Pill variant={d.state === "blocked" ? "danger" : d.state === "done" ? "neutral" : "info"}>{d.state}</Pill>
              {d.state === "blocked" && (
                <div className="mt-1 text-[11.5px] text-fg-2">
                  {reason.label}
                  {d.last_error_class && <span className="ml-1 font-mono text-fg-3">({d.last_error_class})</span>}
                </div>
              )}
            </td>
            <td className="whitespace-nowrap text-fg-3">{formatTime(d.updated_at)}</td>
            <td className="w-10 text-right">{actions.length > 0 && <RowActions menuLabel={`Actions for ${d.request_id}`} actions={actions} />}</td>
          </tr>
        );
      })}
    </Table>
  );
}

function DryRunModal({ orgId, onClose }: { orgId: string; onClose: () => void }) {
  const q = useStaffQuery(`staff:deletion-dry-run:${orgId}`, () => getDeletionDryRun(orgId), [orgId]);
  return (
    <Modal open onClose={onClose} title="Deletion dry run" subtitle="What the deletion driver would do with this org now. Nothing is changed." width={620}>
      {q.error && !q.data ? (
        <ErrorState variant="inline" title="Could not run the dry run" error={q.error} onRetry={q.reload} />
      ) : !q.data ? (
        <TableSkeleton />
      ) : (
        <DryRunView p={q.data} />
      )}
    </Modal>
  );
}

/** DryRunView renders a dry run (rendered by tests). */
export function DryRunView({ p }: { p: DeletionDryRun }) {
  return (
    <div className="flex flex-col gap-4">
      <DefinitionList>
        <DefinitionRow label="Org" value={<span className="break-all font-mono text-[11px]">{p.org_id}</span>} />
        <DefinitionRow label="Kind" value={p.kind} />
        <DefinitionRow label="Status" value={<Pill variant={orgStatusTone(p.status)}>{p.status}</Pill>} />
        <DefinitionRow label="Lifecycle generation" value={p.lifecycle_gen} />
        <DefinitionRow label="Host" value={p.host_id || "not placed"} />
        <DefinitionRow
          label="Subscription"
          value={p.subscription.present ? `${p.subscription.status}${p.subscription.live ? " (live)" : ""}` : "none"}
        />
        <DefinitionRow label="Cancels the subscription" value={p.will_cancel_subscription ? "yes, at cancel_billing" : "no"} />
        <DefinitionRow label="Cooling-off for an owner request opened now" value={coolingOffText(p.cooling_off_seconds)} />
      </DefinitionList>
      {p.request ? (
        <DefinitionList>
          <DefinitionRow label="Open request" value={<span className="font-mono text-[11px]">{p.request.request_id}</span>} />
          <DefinitionRow label="Step, state" value={`${p.request.step}, ${p.request.state}`} />
          <DefinitionRow label="Origin" value={p.request.origin} />
          <DefinitionRow label="Attempts" value={p.request.attempts} />
          <DefinitionRow label="Purge after" value={formatTime(p.request.purge_after)} />
          <DefinitionRow label="Step entered" value={formatTime(p.request.step_entered_at)} />
        </DefinitionList>
      ) : (
        <p className="text-[12px] text-fg-2">No open deletion request: these are the steps one would take.</p>
      )}
      <div>
        <div className="mb-1 text-[11.5px] text-fg-3">Steps left</div>
        <ol className="list-decimal pl-5 font-mono text-[11.5px] text-fg-1">
          {p.steps.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ol>
      </div>
    </div>
  );
}

function ResumeDialog({ row, onClose, onDone }: { row: StaffDeletion; onClose: () => void; onDone: () => void }) {
  const [skipWait, setSkipWait] = useState(false);
  const reason = blockReason(row.blocked_reason);
  const skip = offersSkipWait(row);
  return (
    <ChangeDialog
      open
      title="Resume a blocked deletion"
      destructive={row.kind === "org"}
      summary={
        <div className="flex flex-col gap-3">
          <span>
            Clear the block on the {row.kind === "org" ? "org deletion" : "account deletion follow-up"}{" "}
            <span className="break-all font-mono">{row.request_id}</span> at step <span className="font-mono">{row.step}</span>. The deletion
            driver carries it on at its next pass{row.kind === "org" ? ", which can purge the org" : ""}.
          </span>
          <Callout tone="warn" title={reason.label}>
            {reason.fix}
          </Callout>
          {skip && (
            <Toggle
              on={skipWait}
              onChange={setSkipWait}
              label="Move past the wait: the remaining deactivations will not be acknowledged"
            />
          )}
        </div>
      }
      before={{ state: row.state, step: row.step, blocked_reason: row.blocked_reason ?? null }}
      after={{ state: "resumed", step: skip && skipWait ? "delete_identity" : row.step }}
      confirmLabel="Resume"
      checkKey={`${row.request_id}:${skipWait}`}
      run={(r) => resumeDeletion(row.request_id, r, skip && skipWait).then(() => undefined)}
      onClose={onClose}
      onDone={onDone}
    />
  );
}
