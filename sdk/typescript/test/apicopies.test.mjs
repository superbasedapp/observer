// A second copy of @opentelemetry/api that cannot see the SDK's tracing
// (review AE-7): the API's compatibility rule, and init()/diagnostics()
// naming such a copy once.
import { test, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { InMemorySpanExporter } from "@opentelemetry/sdk-trace-base";

import * as sb from "../dist/esm/index.js";
import { globalApiVersion, readsGlobal } from "../dist/esm/apicopies.js";
import { reset } from "./helpers.mjs";

beforeEach(reset);
after(reset);

test("readsGlobal follows the API's own rule", () => {
  const rows = [
    ["1.9.1", "1.9.1", true],
    ["1.9.0", "1.9.1", true],
    ["1.9.0", "1.10.0", true],
    ["1.10.0", "1.9.1", false],
    ["2.0.0", "1.9.1", false],
    ["1.9.1-rc.1", "1.9.1", false],
    ["1.9.1", "1.10.0-rc.0", false],
    ["0.3.1", "0.3.2", true],
    ["0.3.3", "0.3.2", false],
    ["0.4.0", "0.3.2", false],
    ["x", "1.9.1", false],
  ];
  for (const [copy, global, want] of rows) assert.equal(readsGlobal(copy, global), want, `${copy} reads ${global}`);
});

function pkg(dir, body) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify(body));
}

test("init() and diagnostics() name a copy that cannot see the SDK's tracing, once", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "sb-apicopies-")));
  const scope = join(root, "node_modules", "@opentelemetry");
  // The app's own copy, newer than the SDK's: stranded.
  pkg(join(scope, "api"), { name: "@opentelemetry/api", version: "1.10.0" });
  // An instrumentation with its own older copy: it reads the global.
  pkg(join(scope, "instrumentation-old"), { name: "@opentelemetry/instrumentation-old", version: "0.1.0" });
  pkg(join(scope, "instrumentation-old", "node_modules", "@opentelemetry", "api"), { name: "@opentelemetry/api", version: "1.9.0" });
  // An instrumentation with its own newer copy: stranded too.
  pkg(join(scope, "instrumentation-new"), { name: "@opentelemetry/instrumentation-new", version: "0.1.0" });
  pkg(join(scope, "instrumentation-new", "node_modules", "@opentelemetry", "api"), { name: "@opentelemetry/api", version: "1.11.0" });
  const cwd = process.cwd();
  const warn = console.warn;
  const lines = [];
  console.warn = (m) => lines.push(String(m));
  try {
    process.chdir(root);
    sb.init({ destination: "local", discover: false, exporter: new InMemorySpanExporter() });
    assert.equal(globalApiVersion(), "1.9.1");
    const want = [
      { version: "1.10.0", path: join(scope, "api") },
      { version: "1.11.0", path: join(scope, "instrumentation-new", "node_modules", "@opentelemetry", "api") },
    ];
    const byPath = (a, b) => a.path.localeCompare(b.path);
    assert.deepEqual([...sb.diagnostics().otelApiConflicts].sort(byPath), want.sort(byPath));
    sb.diagnostics();
    const said = lines.filter((l) => l.includes("a second copy of @opentelemetry/api"));
    assert.equal(said.length, 2, said.join("\n"));
    assert.ok(said.some((l) => l.includes("(1.10.0, at ") && l.includes("@opentelemetry/api 1.9.1: spans started through it are not recorded")), said[0]);
  } finally {
    console.warn = warn;
    process.chdir(cwd);
    await sb.shutdown(500);
    rmSync(root, { recursive: true, force: true });
  }
});

test("one copy of the API: nothing to say", async () => {
  const warn = console.warn;
  const lines = [];
  console.warn = (m) => lines.push(String(m));
  try {
    sb.init({ destination: "local", discover: false, exporter: new InMemorySpanExporter() });
    assert.deepEqual(sb.diagnostics().otelApiConflicts, []);
    assert.ok(!lines.some((l) => l.includes("@opentelemetry/api")), lines.join("\n"));
  } finally {
    console.warn = warn;
    await sb.shutdown(500);
  }
});
