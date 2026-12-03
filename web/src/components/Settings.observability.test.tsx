// Apps seam build contract 2.11: the organization judge relay switch
// (observability.admission.judge.use_org_relay) is in the generated settings
// schema, and Settings > AI Apps renders the generic SchemaSection minus the
// keys its hand-written cards own. This pins that the switch is offered
// there (under the [observability.admission.judge] group's Advanced
// disclosure), so no separate control is needed. Rendered with
// react-dom/server against the daemon's real schema.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import schemaJSON from "../../../internal/config/schema/schema.gen.json";
import { SchemaSection } from "@/pages/settings/SchemaSection";
import { SDK_DESTINATION_FIELDS } from "@/pages/settings/SdkDestinationCard";
import { groupByTable, leavesForSection, type ConfigSchemaDescriptor } from "@/lib/configSchema";

const schema = schemaJSON as unknown as ConfigSchemaDescriptor;
const RELAY = "observability.admission.judge.use_org_relay";

// The exclusions Settings > AI Apps passes (Settings.tsx: the section spec's
// Enabled field and the SDK destination card's two fields).
function excluded(): Set<string> {
  return new Set(["Observability.Enabled", ...SDK_DESTINATION_FIELDS]);
}

test("renders observability.admission.judge.use_org_relay", () => {
  const leaves = leavesForSection(schema, "observability", excluded());
  const leaf = leaves.find((l) => l.path === RELAY);
  assert.ok(leaf, "the AI Apps section offers the judge relay switch");
  assert.equal(leaf.kind, "bool");
  const group = groupByTable(schema, leaves).find((g) => g.leaves.some((l) => l.path === RELAY));
  assert.ok(group, "the switch has a group");
  assert.equal(group.path, "observability.admission.judge");

  const html = renderToStaticMarkup(
    <MemoryRouter>
      <SchemaSection section="observability" config={null} schema={schema} excludeFieldPaths={excluded()} onSaved={() => undefined} compact />
    </MemoryRouter>,
  );
  const at = html.indexOf("[observability.admission.judge]");
  assert.ok(at >= 0, "the [observability.admission.judge] group renders");
  const next = html.indexOf("</section>", at);
  const card = html.slice(at, next);
  if (leaf.prominence === "advanced") {
    assert.match(card, /Advanced \(\d+\)/, "the switch sits behind the group's Advanced disclosure");
  } else if (leaf.prominence === "primary") {
    assert.match(card, /use_org_relay|Use org relay|UseOrgRelay/i);
  } else {
    assert.fail(`the switch is ${leaf.prominence}: an expert key needs the page toggle, give it an explicit control`);
  }
});
