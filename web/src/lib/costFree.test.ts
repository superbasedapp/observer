import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { freeCalls, freeCallsLabel, freeCallsSummary, freeCallsTip } from "./costFree.ts";

test("freeCalls counts only a positive whole number", () => {
  assert.equal(freeCalls(undefined), 0);
  assert.equal(freeCalls(null), 0);
  assert.equal(freeCalls(-3), 0);
  assert.equal(freeCalls(Number.NaN), 0);
  assert.equal(freeCalls(2.9), 2);
  assert.equal(freeCalls(7), 7);
});

test("a row of nothing but free calls reads free, a mixed row says how many", () => {
  assert.equal(freeCallsLabel(4, 4), "free");
  assert.equal(freeCallsLabel(1, 3), "1 free");
  assert.equal(freeCallsLabel(0, 3), "");
  assert.equal(freeCallsLabel(undefined, 3), "");
  // A count that exceeds the turns (a stale row) still reads free rather than "5 free" of 4.
  assert.equal(freeCallsLabel(5, 4), "free");
});

test("the window line and the tip name the calls and say they are not spend", () => {
  assert.equal(freeCallsSummary(0), "");
  assert.equal(freeCallsSummary(1), "1 free call");
  assert.equal(freeCallsSummary(12), "12 free calls");
  assert.equal(freeCallsTip(0), "");
  assert.match(freeCallsTip(1), /^1 call OpenCode Zen's free tier/);
  assert.match(freeCallsTip(3), /^3 calls /);
  assert.match(freeCallsTip(3), /not added to spend/);
  assert.match(freeCallsTip(3), /no token counts/);
});

// The page reads free_call_count; the Go cost engine writes it. Pin the one name on both sides.
test("the engine's JSON names match the dashboard's types and CSV", () => {
  const go = readFileSync(new URL("../../../internal/intelligence/cost/summary.go", import.meta.url), "utf8");
  const types = readFileSync(new URL("./types.ts", import.meta.url), "utf8");
  const page = readFileSync(new URL("../pages/Cost.tsx", import.meta.url), "utf8");
  assert.equal((go.match(/`json:"free_call_count,omitempty"`/g) ?? []).length, 2, "Row and Summary both carry it");
  assert.equal((types.match(/free_call_count\?: number;/g) ?? []).length, 2);
  assert.match(page, /FreeCallsPill free=\{row\.free_call_count\} turns=\{row\.turn_count\}/);
  assert.match(page, /FreeCallsPill free=\{models\.data\?\.free_call_count\} summary/);
  assert.match(page, /header: "free_call_count"/);
});
