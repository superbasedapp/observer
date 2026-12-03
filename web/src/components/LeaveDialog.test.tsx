// Apps seam build contract 2.8: the Leave dialog warns, in the contract's
// exact words, that judged rules are removed and that the local policy
// starts as a copy of the organization's version; a managed machine adds
// that the organization is alerted. Rendered with react-dom/server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { LeaveDialog } from "@/pages/settings/EnrolmentSection";
import type { EnrolLeaveAdmission } from "@/lib/enrolment";

import { before } from "node:test";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";

// The deep links go through the visibility gate (GatedLink): answer the
// governance read as an ungoverned machine's, so they render as links.
before(() =>
  apiCache.fetch(buildUrl("/api/governance"), async () => ({
    active: false,
    state: "no_grant",
    version: 0,
    notice: {},
    hidden_sections: [],
    read_only_sections: [],
    hidden_settings: [],
    read_only_settings: [],
  })),
);

const noop = () => undefined;

function render(admission: EnrolLeaveAdmission | null): string {
  return renderToStaticMarkup(
    <MemoryRouter>
      <LeaveDialog
        open
        orgLabel="Acme"
        plan={[]}
        steps={[]}
        admission={admission}
        busy={false}
        error={null}
        unsent={null}
        onCancel={noop}
        onConfirm={noop}
        onLeaveAnyway={noop}
      />
    </MemoryRouter>,
  ).replaceAll("&#x27;", "'");
}

test("judged warning text", () => {
  const managed = render({ org: "Acme", version: 12, judged: ["use-case"], managed: true });
  const lines = [
    "Judged rules are removed, because they need the org's judge.",
    "Local policy starts as a copy of Acme's policy version 12 without them.",
    "Your organization is alerted that this machine signed out.",
  ];
  let at = -1;
  for (const l of lines) {
    const i = managed.indexOf(l);
    assert.ok(i > at, `"${l}" shows, in order`);
    at = i;
  }
  assert.match(managed, /Judged rules removed: use-case\./);
  assert.match(managed, /href="\/policies"/, "the next step links to the policy");

  const individual = render({ org: "Acme", version: 3, judged: [], managed: false });
  assert.ok(individual.includes("Local policy starts as a copy of Acme's policy version 3 without them."));
  assert.ok(!individual.includes("Your organization is alerted"), "an individual leave alerts nobody");

  const none = render(null);
  assert.ok(!none.includes("Judged rules are removed"), "no org policy held: no warning");
});
