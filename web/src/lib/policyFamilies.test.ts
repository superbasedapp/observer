import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CLASS_TEXT,
  decidedByText,
  OWNER_DISCLOSURE,
  PENDING_TEXT,
  showOwnerDisclosure,
  showRemoveAutoAccepted,
  needsAttention,
  publishedText,
  remedyCommand,
  remedyConfig,
  resultLine,
  showTeamQuestion,
  sortRows,
  STATE_VIEW,
  type PolicyFamiliesStatus,
  type PolicyFamilyRow,
} from "./policyFamilies.ts";

const row = (over: Partial<PolicyFamilyRow>): PolicyFamilyRow => ({
  family: "admission.input",
  published: true,
  published_version: 4,
  state: "not_accepted",
  pending: "ask",
  accept_key: "accept_families",
  preauth_key: "preauthorize_enforce",
  ...over,
});

const status = (over: Partial<PolicyFamiliesStatus>): PolicyFamiliesStatus => ({
  class: "team",
  config_path: "/home/u/.observer/config.toml",
  published_known: true,
  families: [],
  ...over,
});

test("every class and state has words", () => {
  for (const c of ["unenrolled", "individual", "managed_no_consent", "team", "owner"] as const) {
    assert.ok(CLASS_TEXT[c].length > 0, c);
  }
  for (const s of ["accepted_enforce", "accepted", "declined", "not_accepted"] as const) {
    assert.ok(STATE_VIEW[s].text.length > 0, s);
  }
});

test("needsAttention: one row per case", () => {
  const rows: { name: string; r: PolicyFamilyRow; want: boolean }[] = [
    { name: "published, not accepted, waiting", r: row({}), want: true },
    { name: "accepted without enforce", r: row({ state: "accepted", pending: "none" }), want: true },
    { name: "accepted with enforce", r: row({ state: "accepted_enforce", pending: "none" }), want: false },
    { name: "declined", r: row({ state: "declined", pending: "none" }), want: false },
    { name: "accepted automatically next", r: row({ pending: "accept_enforce" }), want: false },
    { name: "not published", r: row({ published: false, pending: "none" }), want: false },
  ];
  for (const c of rows) assert.equal(needsAttention(c.r), c.want, c.name);
});

test("remedy names the family, the command and both keys", () => {
  assert.equal(remedyCommand("admission.input"), "observer org policy accept admission.input --enforce");
  const cfg = remedyConfig(row({ family: "security.scanning", accept_key: "accept_module_families", preauth_key: "preauthorize_module_enforce" }));
  assert.match(cfg, /accept_module_families/);
  assert.match(cfg, /preauthorize_module_enforce/);
  assert.match(cfg, /"security\.scanning"/);
});

test("sortRows puts published first, then by name", () => {
  const out = sortRows([row({ family: "node.features", published: false }), row({ family: "z.family" }), row({ family: "a.family" })]);
  assert.deepEqual(out.map((r) => r.family), ["a.family", "z.family", "node.features"]);
  assert.deepEqual(sortRows(null), []);
});

test("publishedText", () => {
  assert.equal(publishedText(row({})), "published v4");
  assert.equal(publishedText(row({ published_version: 0 })), "published");
  assert.equal(publishedText(row({ published: false })), "not published");
});

test("the team question shows only for an unanswered team", () => {
  assert.equal(showTeamQuestion(status({})), true);
  assert.equal(showTeamQuestion(status({ team_choice: "declined" })), false);
  assert.equal(showTeamQuestion(status({ class: "owner" })), false);
});

test("resultLine says whether a restart is needed", () => {
  const st = status({});
  assert.match(resultLine({ status: st, changed: true, families: ["admission.input"], applies_live: true }), /no restart is needed/);
  assert.match(resultLine({ status: st, changed: true, families: ["admission.input"], applies_live: false }), /observer start/);
  assert.equal(resultLine({ status: st, changed: false, applies_live: true }), "Nothing changed in config.toml.");
});

test("the owner disclosure shows until answered, and not over a broken record", () => {
  assert.equal(showOwnerDisclosure(status({ class: "owner", owner_disclosure: true })), true);
  assert.equal(showOwnerDisclosure(status({ class: "owner" })), false);
  assert.equal(showOwnerDisclosure(status({ class: "team", owner_disclosure: true })), false);
  assert.equal(showOwnerDisclosure(status({ class: "owner", owner_disclosure: true, record_error: "corrupt" })), false);
  assert.ok(OWNER_DISCLOSURE.includes("Nothing is accepted until you choose"));
});

test("removing the automatic accepts is offered only after accept-none", () => {
  assert.equal(showRemoveAutoAccepted(status({ team_choice: "declined", auto_accepted: ["admission.input"] })), true);
  assert.equal(showRemoveAutoAccepted(status({ team_choice: "declined" })), false);
  assert.equal(showRemoveAutoAccepted(status({ team_choice: "accept_published", auto_accepted: ["admission.input"] })), false);
});

test("a broken record hides the team question", () => {
  assert.equal(showTeamQuestion(status({ record_error: "corrupt" })), false);
});

test("an automatic accept without enforce needs no attention", () => {
  assert.equal(needsAttention(row({ pending: "accept" })), false);
  assert.ok((PENDING_TEXT.accept ?? "").includes("enforce not authorized"));
});

test("decidedByText ignores Object.prototype keys", () => {
  for (const by of ["toString", "constructor", "__proto__"]) assert.equal(decidedByText(by), "-", by);
  assert.equal(decidedByText("owner_auto"), "automatically (your own organization)");
});

test("resultLine names released families", () => {
  const st = status({});
  assert.match(resultLine({ status: st, changed: true, families: [], released: ["admission.input"], applies_live: true }), /Removed admission\.input/);
});
