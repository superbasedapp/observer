// secAssessFixes.test.ts: the web half of the "no dead ends" rule. The Go test
// TestEveryAssessReasonHasAWebFix pins that every reason code has a row; this
// pins that every row is one a person can act on: it has an action or says
// plainly that nobody can, it speaks in sentences rather than codes, its
// buttons are ones its screen supplies, and it links no page an organization
// may hide except through the table of places (which the screens render with
// GatedLink).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { CODE_SECURITY_SETTINGS } from "./codeSecuritySettings.ts";
import { clearanceRegExp, parseClearanceList } from "./secAssessBanned.ts";
import { FIX_ROWS, FIX_SURFACES, fixKeyOf, fixRowOf, fixSurfaceOf } from "./secAssessFixes.ts";
import { PLACES } from "./settingsPlaces.ts";

function repoFile(rel: string): string {
  for (const f of [path.resolve(process.cwd(), "..", rel), path.resolve(process.cwd(), rel)]) {
    try {
      readFileSync(f);
      return f;
    } catch {
      // try the next place
    }
  }
  throw new Error(`${rel} is not found`);
}

const BANNED = clearanceRegExp(parseClearanceList(readFileSync(repoFile("internal/secassess/testdata/clearance_words.json"), "utf8")));
const KEYS = Object.keys(FIX_ROWS);

test("every row says who can fix it, and has an action unless nobody can", () => {
  assert.ok(KEYS.length > 90, `the table holds ${KEYS.length} rows`);
  for (const k of KEYS) {
    const r = fixRowOf(k);
    assert.ok(r, k);
    assert.ok(r.text.trim().length > 20, `${k} has no sentence`);
    if (r.who === "nobody") {
      assert.equal(r.actions.length, 0, `${k}: a nobody row offers no link and no button`);
    } else {
      assert.ok(r.actions.length > 0, `${k}: a row somebody can fix needs an action`);
    }
    if (r.who === "someone") assert.ok(r.by, `${k}: a row for someone else names who`);
  }
});

test("a row never shows a raw code, an em dash or a word the module never uses", () => {
  for (const k of KEYS) {
    const t = fixRowOf(k)!.text;
    assert.doesNotMatch(t, /\b[a-z0-9]+(?:_[a-z0-9]+)+\b/, `${k} shows a code: ${t}`);
    assert.ok(!t.includes("—") && !t.includes("–"), `${k} has a dash`);
    assert.doesNotMatch(t, /\b(verified|confirmed)\b/i, `${k}: ${t}`);
    assert.doesNotMatch(t, BANNED, `${k}: ${t}`);
  }
});

test("every button of a row is one its screen supplies, and a screen with no buttons gets a link", () => {
  for (const k of KEYS) {
    const r = fixRowOf(k)!;
    const surface = fixSurfaceOf(k);
    const allowed: readonly string[] = FIX_SURFACES[surface];
    for (const a of r.actions) {
      if (a.kind === "button") assert.ok(allowed.includes(a.id), `${k} uses the button ${a.id}, which the ${surface} screen does not supply`);
    }
    if (r.who !== "nobody" && allowed.length === 0) {
      assert.ok(
        r.actions.some((a) => a.kind !== "button"),
        `${k}: the ${surface} screen has no buttons, so the row needs a link`,
      );
    }
  }
});

test("every setting is a Code security row and every place is in the table of places", () => {
  const settingKeys = new Set(CODE_SECURITY_SETTINGS.map((s) => s.key));
  for (const k of KEYS) {
    for (const a of fixRowOf(k)!.actions) {
      if (a.kind === "setting") assert.ok(settingKeys.has(a.key), `${k}: no setting ${a.key}`);
      if (a.kind === "place") assert.ok(Object.prototype.hasOwnProperty.call(PLACES, a.place), `${k}: no place ${a.place}`);
    }
  }
});

test("the table names no page by path: places come through settingsPlaces, which the screens render with GatedLink", () => {
  const src = readFileSync(repoFile("web/src/lib/secAssessFixes.ts"), "utf8");
  assert.doesNotMatch(src, /["'`]\/(?:code-security|security|settings|terminals|routing)[?/"'`]/);
});

test("the key of a family and a code, and a key with no row", () => {
  assert.equal(fixKeyOf("replay", "no_model"), "replay_no_model");
  assert.equal(fixKeyOf("record", "record_off"), "record_off");
  assert.equal(fixRowOf("replay_no_such_code"), undefined);
  assert.equal(fixRowOf("toString"), undefined);
});
