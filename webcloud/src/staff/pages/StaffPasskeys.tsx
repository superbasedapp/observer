// Staff passkeys (the staff console's twin of `observer-cloud staff
// credentials`; route GET /staff/api/staff/{id}/credentials, action
// staff.read, admin only). Read only: one staff member's passkeys (id,
// label, transports, created, last used, revoked), opening on the signed-in
// admin's own. Enrolling and revoking stay with the operator on the box
// (`observer-cloud staff enrol`, `staff revoke-credential`): they are the
// console's trust root and its recovery path when no passkey works.

import { useState } from "react";
import { KeyRound, Search } from "lucide-react";
import { Button } from "@shared/primitives/Button";
import { Callout } from "@shared/primitives/Callout";
import { Card } from "@shared/primitives/Card";
import { EmptyState } from "@shared/primitives/EmptyState";
import { ErrorState } from "@shared/primitives/ErrorState";
import { Input } from "@shared/primitives/Input";
import { PageHeader } from "@shared/primitives/PageHeader";
import { Pill } from "@shared/primitives/Pill";
import { TableSkeleton } from "@shared/primitives/Skeleton";
import { Table } from "@shared/primitives/Table";
import { listStaffCredentials, type StaffCredential } from "../api";
import { passkeySummary } from "../lib/deletions";
import { formatTime } from "../lib/model";
import { useStaff, useStaffQuery } from "../session";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function StaffPasskeys() {
  const staff = useStaff();
  const on = staff.feature("staff_credentials") && staff.may("staff.read");
  const [draft, setDraft] = useState(staff.me.staff_id);
  const [staffId, setStaffId] = useState(staff.me.staff_id);
  const q = useStaffQuery(on && staffId ? `staff:credentials:${staffId}` : null, () => listStaffCredentials(staffId), [staffId]);
  const valid = UUID.test(draft.trim());
  return (
    <div className="flex flex-col gap-5">
      <PageHeader title="Staff passkeys" icon={KeyRound} sub="A staff member's passkeys: public facts only. Revoking one is the operator's recovery path on the box." />
      {!on ? (
        <EmptyState
          variant="inline"
          title="Staff passkeys are not available to you"
          body={staff.feature("staff_credentials") ? `Only admin reads them; your role is ${staff.me.role}.` : "Their route is not mounted on this staff server."}
        />
      ) : (
        <>
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (valid) setStaffId(draft.trim().toLowerCase());
            }}
          >
            <div className="min-w-[320px] flex-1">
              <Input
                label="Staff id"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                help="Staff ids appear in the audit log (staff:<id>). Yours is filled in."
                error={draft.trim() !== "" && !valid ? "Not a staff id" : undefined}
                mono
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            <Button type="submit" size="sm" variant="secondary" iconLeft={Search} disabled={!valid}>
              Show
            </Button>
          </form>
          <Card title={staffId === staff.me.staff_id ? "Your passkeys" : `Passkeys of staff ${staffId.slice(0, 8)}`} sub={q.data ? passkeySummary(q.data.active, q.data.credentials.length) : undefined}>
            {q.error && !q.data ? (
              <ErrorState variant="inline" title="Could not load the passkeys" error={q.error} onRetry={q.reload} />
            ) : !q.data ? (
              <TableSkeleton />
            ) : q.data.credentials.length === 0 ? (
              <EmptyState variant="inline" title="No passkeys" body="The operator issues an enrolment code with observer-cloud staff enrol --staff-id." />
            ) : (
              <PasskeyTable creds={q.data.credentials} />
            )}
          </Card>
          {q.data && q.data.active < 2 && (
            <Callout tone="warn" title="Register a backup passkey">
              Fewer than two active passkeys: a lost one would lock this staff member out until the operator issues a new code.
            </Callout>
          )}
        </>
      )}
    </div>
  );
}

/** PasskeyTable lists passkeys (rendered by tests). */
export function PasskeyTable({ creds }: { creds: StaffCredential[] }) {
  return (
    <Table
      padded
      minWidth={760}
      head={
        <tr>
          <th>Passkey</th>
          <th>Label</th>
          <th>State</th>
          <th>Created</th>
          <th>Last used</th>
        </tr>
      }
    >
      {creds.map((c) => (
        <tr key={c.credential_id} className={c.active ? undefined : "text-fg-3"}>
          <td className="max-w-[220px] truncate font-mono text-[11px]" title={c.credential_id}>
            {c.credential_id}
          </td>
          <td>
            {c.label || "-"}
            {c.transports.length > 0 && <div className="text-[11px] text-fg-3">{c.transports.join(", ")}</div>}
          </td>
          <td className="whitespace-nowrap">
            {c.active ? <Pill variant="success">active</Pill> : <Pill variant="neutral">revoked {formatTime(c.revoked_at)}</Pill>}
          </td>
          <td className="whitespace-nowrap">{formatTime(c.created_at)}</td>
          <td className="whitespace-nowrap">{c.last_used_at ? formatTime(c.last_used_at) : "never"}</td>
        </tr>
      ))}
    </Table>
  );
}
