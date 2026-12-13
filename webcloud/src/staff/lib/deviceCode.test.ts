// Unit tests of the CLI sign-in code rules (lib/deviceCode.ts): the
// normalizer mirrors normStaffUserCode in api/staffdevice.go case by case.

import assert from "node:assert/strict";
import test from "node:test";

import { normDeviceCode, typedCodeMatches } from "./deviceCode.ts";

test("normDeviceCode accepts what a person types", () => {
  for (const [input, want] of [
    ["BCDF-GHJK", "BCDF-GHJK"],
    ["bcdfghjk", "BCDF-GHJK"],
    ["bcdf ghjk", "BCDF-GHJK"],
    [" b-c-d-f-g-h-j-k ", "BCDF-GHJK"],
  ]) {
    assert.equal(normDeviceCode(input), want, input);
  }
});

test("normDeviceCode refuses what is not a code", () => {
  for (const input of ["", "BCDF-GHJ", "BCDF-GHJKL", "ABCD-GHJK", "BCDF-GHJ1", "BCDF_GHJK"]) {
    assert.equal(normDeviceCode(input), "", input);
  }
});

test("typedCodeMatches needs the same code", () => {
  assert.equal(typedCodeMatches("bcdfghjk", "BCDF-GHJK"), true);
  assert.equal(typedCodeMatches("", "BCDF-GHJK"), false);
  assert.equal(typedCodeMatches("BCDF-GHJL", "BCDF-GHJK"), false);
  assert.equal(typedCodeMatches("nonsense", "nonsense"), false);
});
