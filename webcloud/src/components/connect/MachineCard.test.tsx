// Render tests of the account home's machine card while the dashboard its
// newest machine connected to is being set up (NEWORG round 2, N7): a short
// note and no Open button; once the server sends the address, the button and
// no note.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MachineCard } from "./MachineCard";
import { HOME_MACHINE_SETTING_UP, homeMachineView } from "../../lib/connectModel";
import type { ConnectHome, ConnectMachine } from "../../api";

const target = { org_id: "o", slug: "u-p", kind: "personal" as const, display_name: "Sam", share_level: "summary" as const };

function machine(over: Partial<ConnectMachine> = {}): ConnectMachine {
  return { request_id: "r1", machine_name: "studio", os: "darwin", approved_at: "2026-12-12T00:00:00Z", target, ...over };
}

const home = (m: ConnectMachine): ConnectHome => ({ devices: 1, recent: [m] });

test("a dashboard being set up shows the note and no Open button", () => {
  const out = renderToStaticMarkup(<MachineCard view={homeMachineView(home(machine({ target_state: "provisioning" })), null)} initialTab="unix" />);
  assert.match(out, /Connected: studio/);
  assert.ok(out.includes(HOME_MACHINE_SETTING_UP.personal));
  assert.match(out, /data-testid="machine-card-note"/);
  assert.doesNotMatch(out, /Open your dashboard/);
});

test("once active the card shows the Open button and no note", () => {
  const url = "https://u-p.superbased.app/";
  const out = renderToStaticMarkup(
    <MachineCard view={homeMachineView(home(machine({ target_state: "active", open_url: url })), null)} initialTab="unix" />,
  );
  assert.match(out, /Open your dashboard/);
  assert.ok(out.includes(`href="${url}"`));
  assert.doesNotMatch(out, /machine-card-note/);
});
