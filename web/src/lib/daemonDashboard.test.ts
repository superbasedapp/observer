import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { NO_CAPTURE_HERE, OPEN_DAEMON_DASHBOARD } from "./daemonDashboard.ts";

const repo = fileURLToPath(new URL("../../../", import.meta.url));

test("the dashboard sentence matches the daemon's own", () => {
  const go = readFileSync(path.join(repo, "internal/intelligence/dashboard/unavailable_words.go"), "utf8");
  const m = go.match(/const openDaemonDashboard = "([^"]*)"/);
  assert.ok(m, "openDaemonDashboard const not found");
  assert.equal(OPEN_DAEMON_DASHBOARD, m[1]);
  assert.ok(NO_CAPTURE_HERE.endsWith(OPEN_DAEMON_DASHBOARD));
});

// The pages that used to tell a dashboard user to run a command now name the
// dashboard to open (v1.49.2 round 2). The security module's pages are its
// own and are not read here.
const SWEPT = [
  "web/src/components/FirstRunModal.tsx",
  "web/src/components/JumpInButton.tsx",
  "web/src/components/ToolCoverage.tsx",
  "web/src/components/SandboxesTab.tsx",
  "web/src/lib/firstRun.ts",
  "web/src/lib/coverage.ts",
  "web/src/lib/toolUninstall.ts",
  "web/src/pages/Components.tsx",
];

test("the swept pages never tell the reader to run observer start", () => {
  for (const f of SWEPT) {
    const src = readFileSync(path.join(repo, f), "utf8")
      .split("\n")
      .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
      .join("\n");
    assert.doesNotMatch(src, /observer start/, f);
  }
});
