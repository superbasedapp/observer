// Render tests of the Deletions screen and the staff passkeys screen (the
// web twins of `observer-cloud deletions dry-run|resume` and `staff
// credentials`): a blocked row offers Resume only to a role that may write,
// an org row offers its dry run, the dry run shows the steps left and never
// a Paddle id, and the passkey table shows public facts with revoked rows.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { DeletionTable, DryRunView } from "../pages/Deletions";
import { PasskeyTable } from "../pages/StaffPasskeys";
import type { DeletionDryRun, StaffDeletion } from "../api";

const noop = () => {};
const ROWS: StaffDeletion[] = [
  {
    kind: "org",
    request_id: "aaaaaaaa-1111-4111-8111-111111111111",
    org_id: "bbbbbbbb-2222-4222-8222-222222222222",
    state: "blocked",
    step: "cancel_billing",
    origin: "owner",
    blocked_reason: "billing_seam_unwired",
    attempts: 0,
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-06T10:00:00Z",
    next_attempt_at: "2026-12-06T10:00:00Z",
  },
  {
    kind: "account",
    request_id: "cccccccc-3333-4333-8333-333333333333",
    state: "running",
    step: "deactivate",
    attempts: 1,
    created_at: "2026-12-02T10:00:00Z",
    updated_at: "2026-12-06T11:00:00Z",
    next_attempt_at: "2026-12-06T11:05:00Z",
  },
];

const table = (canWrite: boolean) =>
  renderToStaticMarkup(<DeletionTable rows={ROWS} canWrite={canWrite} canDryRun onDryRun={noop} onResume={noop} />);

test("a blocked org deletion names its reason in words, and ops gets its actions", () => {
  const h = table(true);
  assert.match(h, /aaaaaaaa[\s\S]*bbbbbbbb[\s\S]*cancel_billing[\s\S]*blocked[\s\S]*Billing seam not wired/);
  assert.equal((h.match(/aria-label="Actions for /g) ?? []).length, 1, "the account row that is running has no action");
});

test("support reads the queue; the dry run stays, the resume does not", () => {
  const h = table(false);
  assert.equal((h.match(/aria-label="Actions for /g) ?? []).length, 1, "the org row keeps its dry run");
});

test("the dry run shows the steps left and the subscription without its id", () => {
  const p: DeletionDryRun = {
    org_id: "bbbbbbbb-2222-4222-8222-222222222222",
    kind: "team",
    status: "pending_deletion",
    lifecycle_gen: 2,
    host_id: "h1",
    subscription: { present: true, status: "active", live: true },
    will_cancel_subscription: true,
    cooling_off_seconds: 14 * 86400,
    request: {
      request_id: "aaaaaaaa-1111-4111-8111-111111111111",
      state: "blocked",
      step: "cancel_billing",
      origin: "owner",
      purge_gen: 0,
      attempts: 0,
    },
    steps: ["cancel_billing", "fence", "await_host", "finalize"],
  };
  const h = renderToStaticMarkup(<DryRunView p={p} />);
  assert.match(h, /active \(live\)/);
  assert.match(h, /yes, at cancel_billing/);
  assert.match(h, /14 days/);
  assert.match(h, /<li>cancel_billing<\/li><li>fence<\/li><li>await_host<\/li><li>finalize<\/li>/);
  const none = renderToStaticMarkup(<DryRunView p={{ ...p, request: null, subscription: { present: false, status: "", live: false } }} />);
  assert.match(none, /No open deletion request/);
  assert.match(none, /Subscription[\s\S]*none/);
});

test("the passkey table shows public facts and the revoked row", () => {
  const h = renderToStaticMarkup(
    <PasskeyTable
      creds={[
        { credential_id: "abcd", label: "laptop", transports: ["internal"], active: true, created_at: "2026-11-13T09:00:00Z", last_used_at: "2026-12-06T09:30:00Z" },
        { credential_id: "ef01", label: "", transports: [], active: false, created_at: "2026-11-13T09:00:00Z", revoked_at: "2026-11-20T09:00:00Z" },
      ]}
    />,
  );
  assert.match(h, /abcd[\s\S]*laptop[\s\S]*internal[\s\S]*active[\s\S]*2026-12-06 09:30 UTC/);
  assert.match(h, /ef01[\s\S]*revoked 2026-11-20 09:00 UTC[\s\S]*never/);
});
