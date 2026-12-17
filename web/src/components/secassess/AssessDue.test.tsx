// Component tests of the Due reminder (lane A8, beta), rendered with
// react-dom/server under node's test runner (scripts/test-components.mjs, no
// DOM). A click cannot be simulated here; what a click sends is the same route
// and confirm token a person uses (pinned in the Go end-to-end test
// OBSERVER_SECASSESS_DUE_E2E). These prove each place shows what the rules
// decided: the chip with its reason and the beta mark, the link to the ready
// plan, Remind me later and Turn off with what they do in words, the Overview
// line only while a project is Due, and a hidden or unchecked reminder with
// its undo or the row that says what to do.

import { before, test } from "node:test";
import assert from "node:assert/strict";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { DueBlockView, DueLineView, DueUndoView, DUE_QUIET } from "@/components/secassess/AssessDue";
import { AssessPlanDialog } from "@/components/secassess/AssessPlanDialog";
import { buildUrl } from "@/lib/api";
import { apiCache } from "@/lib/useApi";
import { DUE_BETA_WORDS, dueReadyOf, type DueList, type DuePlan, type DueProject } from "@/lib/secAssessDue";
import type { AssessKind } from "@/lib/secAssess";

const consoleError = console.error;
console.error = (...args: unknown[]) => {
  if (typeof args[0] === "string" && args[0].includes("useLayoutEffect does nothing on the server")) return;
  consoleError(...args);
};

function render(el: ReactElement): string {
  return renderToStaticMarkup(<MemoryRouter>{el}</MemoryRouter>);
}
function text(html: string): string {
  return html.replace(/<[^>]*>/g, " ").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/\s+/g, " ");
}
const noop = () => undefined;

// The governance answer the links are gated by: a solo machine shows every page, a managed one that hides Code security does not.
const GOVERNANCE_PATH = buildUrl("/api/governance");
const lists = { hidden_sections: [], read_only_sections: [], hidden_settings: [], read_only_settings: [] };
const SOLO = { active: false, state: "no_grant", version: 0, notice: {}, ...lists };
const MANAGED = { ...SOLO, managed: true, visibility: { managed_defaults: true, ...lists, hidden_sections: ["code-security"] } };
const answer = (g: unknown) => apiCache.fetch(GOVERNANCE_PATH, async () => g);
before(() => answer(SOLO));

function due(hash: string, why: string, over: Partial<DueProject> = {}): DueProject {
  return { hash, name: `app-${hash}`, on_disk: true, root_path: `/work/${hash}`, verdict: { state: "due", code: why.startsWith("a newer") ? "due_release" : "due_days", why, words: `Words for ${hash}.`, days: 41 }, ...over };
}
function list(projects: DueProject[], over: Partial<DueList> = {}): DueList {
  return { confirm_token: "t", beta: DUE_BETA_WORDS, now: "2026-12-15T09:00:00Z", settings: { after_release: true, after_days: 30, without_run: false }, projects, remind_days: 7, ...over };
}

test("a Due project shows the chip with its reason, the beta mark and sentence, the plan link and both choices", () => {
  const html = render(<DueBlockView list={list([due("a", "a newer release v1.1.0 exists")])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.match(html, /data-testid="assess-due-chip"/);
  assert.ok(text(html).includes("Due: a newer release v1.1.0 exists"));
  assert.match(html, /data-testid="assess-due-beta-mark"/);
  assert.ok(text(html).includes(DUE_BETA_WORDS), "the beta sentence is on screen, not only in a tooltip");
  assert.match(html, /href="\/code-security\?tab=assessments&amp;due=a"/);
  assert.match(html, /data-testid="assess-due-later"/);
  assert.match(html, /data-testid="assess-due-off"/);
  assert.ok(text(html).includes("Hides this reminder for 7 days"), "Remind me later says how long");
  assert.ok(text(html).includes("for this project only"), "Turn off says whether it is for this project or all");
  assert.ok(text(html).includes("Nothing starts until you press Start there"));
  assert.doesNotMatch(html, /data-testid="assess-due-quiet"/);
});

test("on a managed machine that hides Code security the plan link reads Managed by your organization and offers the request", async () => {
  await answer(MANAGED);
  try {
    const html = render(<DueBlockView list={list([due("a", "last pen test 41 days ago")])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
    assert.match(html, /Managed by your organization|managed-link/);
    assert.match(html, /data-testid="assess-reason-fix-ask"/);
    assert.doesNotMatch(html, /<a [^>]*due=a/);
  } finally {
    await answer(SOLO);
  }
});

test("the days reason reads the same way", () => {
  const html = render(<DueBlockView list={list([due("a", "last pen test 41 days ago")])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.ok(text(html).includes("Due: last pen test 41 days ago"));
});

test("a Due project whose release check could not run says so, with the row that fixes it", () => {
  const p = due("a", "last pen test 41 days ago", { verdict: { state: "due", code: "due_days", why: "last pen test 41 days ago", words: "w", days: 41, release_check: "git_unavailable", release_words: "The release check could not run: git was not found on this machine." } });
  const html = render(<DueBlockView list={list([p])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.match(html, /data-testid="assess-due-release-unchecked"/);
  assert.match(html, /data-fix="due_git_unavailable"/);
});

test("a project whose folder is not here has no plan link and says what to do", () => {
  const html = render(<DueBlockView list={list([due("a", "last pen test 41 days ago", { on_disk: false })])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.doesNotMatch(html, /assess-due-plan-link/);
  assert.match(html, /data-fix="due_folder_gone"/);
});

test("a reminder hidden for now and one turned off each have their undo and their row", () => {
  const reminded = due("b", "last pen test 41 days ago", { remind_until: "2026-12-22T09:00:00Z", verdict: { state: "reminded", code: "reminded_later", why: "last pen test 41 days ago", words: "w", days: 41, hidden_code: "due_days" } });
  const off = due("c", "a newer release v2 exists", { off: true, verdict: { state: "off", code: "turned_off", why: "a newer release v2 exists", words: "w", days: 4, hidden_code: "due_release" } });
  const html = render(<DueBlockView list={list([reminded, off])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.doesNotMatch(html, /data-testid="assess-due-chip"/, "a hidden reminder is not shown as Due");
  assert.match(html, /data-testid="assess-due-undo-show"/);
  assert.match(html, /data-testid="assess-due-undo-on"/);
  assert.ok(text(html).includes("hidden until 2026-12-22"));
});

test("a turned-off or hidden reminder says it once: the line, one undo button and the link to the setting, never the row's second copy of the sentence and button", () => {
  const off = due("c", "no pen test yet", { name: "shop", off: true, verdict: { state: "off", code: "turned_off", why: "no pen test yet", words: "w", days: 0, hidden_code: "due_no_run" } });
  const html = render(<DueBlockView list={list([off])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  const t = text(html);
  assert.ok(t.includes("Due reminders are turned off for shop. It would say: no pen test yet."));
  assert.equal((t.match(/Turn it back on/g) ?? []).length, 1, "one button to turn it back on");
  assert.doesNotMatch(html, /data-button="due_on"/, "the row's own button is not drawn beside the line's");
  assert.doesNotMatch(t, /Turn them back on here/, "the row's sentence repeats the line");
  assert.match(html, /data-testid="assess-setting-link"[^>]*data-setting="security\.assessments\.due_after_release"|data-setting="security\.assessments\.due_after_release"[^>]*data-testid="assess-setting-link"/, "the link to the setting stays");
  const later = due("b", "last pen test 41 days ago", { remind_until: "2026-12-22T09:00:00Z", verdict: { state: "reminded", code: "reminded_later", why: "last pen test 41 days ago", words: "w", days: 41, hidden_code: "due_days" } });
  const hidden = render(<DueBlockView list={list([later])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.doesNotMatch(hidden, /data-button="due_show"/, "the row's own Show button is not drawn beside the line's");
  assert.doesNotMatch(text(hidden), /Remind me later is hiding this reminder/);
  assert.equal((text(hidden).match(/Show it now/g) ?? []).length, 1);
  // A line with no undo of its own keeps its row.
  const unchecked = due("a", "", { verdict: { state: "unchecked", code: "not_a_repo", words: "The release check could not run: this project's folder is not a git repository.", days: 41 } });
  assert.match(render(<DueBlockView list={list([unchecked])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />), /data-fix="due_not_a_repo"/);
});

test("a project with no pen test yet is not asked to repeat one: its words say Due for a pen test and Prepare a plan", () => {
  const none = due("n", "no pen test yet", { verdict: { state: "due", code: "due_no_run", why: "no pen test yet", words: "No pen test has been run on this project yet.", days: 0 } });
  const again = due("a", "last pen test 41 days ago");
  const only = text(render(<DueBlockView list={list([none])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />));
  assert.ok(only.includes("Due for a pen test"));
  assert.ok(only.includes("Prepare a plan"));
  assert.ok(only.includes("Opens the start form. Nothing starts until you press Start there."));
  assert.doesNotMatch(only, /another pen test|same plan|last pen test's/);
  // A list of projects that all had a pen test keeps its words.
  const withRun = text(render(<DueBlockView list={list([again])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />));
  assert.ok(withRun.includes("Due for another pen test"));
  assert.ok(withRun.includes("Prepare the same plan"));
  assert.ok(withRun.includes("Opens the start form with the last pen test's addresses, names and start choices filled in."));
  // A list that mixes both reads neutral, and each project keeps its own link words.
  const mixed = render(<DueBlockView list={list([again, none])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.equal(text(mixed).includes("Due for another pen test"), false);
  assert.ok(text(mixed).includes("Due for a pen test"));
  assert.ok(text(mixed).includes("Prepare the same plan") && text(mixed).includes("Prepare a plan"));
  // The Overview line follows the same rule, over every Due project and not only the two it names.
  const line = render(<DueLineView list={list([again, due("b", "last pen test 50 days ago"), none])} state={DUE_QUIET} onChange={noop} />);
  assert.match(line, /aria-label="Due for a pen test"/);
  assert.equal(text(line).includes("another pen test"), false);
  assert.match(render(<DueLineView list={list([again])} state={DUE_QUIET} onChange={noop} />), /aria-label="Due for another pen test"/);
});

test("the Turn off hint sends a reader to the rules in Settings with the link, and says switch the rules off", () => {
  const html = render(<DueBlockView list={list([due("a", "last pen test 41 days ago")])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.ok(text(html).includes("switch the rules off in Settings"));
  assert.equal(text(html).includes("switch off both rules"), false);
  assert.match(html, /data-testid="assess-setting-link"/);
});

test("a reminder that could not be checked says so and offers Check again; it is never shown as up to date", () => {
  const p = due("a", "", { verdict: { state: "unchecked", code: "not_a_repo", words: "The release check could not run: this project's folder is not a git repository.", days: 41 } });
  const html = render(<DueBlockView list={list([p])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.match(html, /data-state="unchecked"/);
  assert.match(html, /data-fix="due_not_a_repo"/);
  assert.match(html, /data-button="recheck"/);
  assert.doesNotMatch(html, /up to date/i);
});

test("when the reminder's own files cannot be read the block says so", () => {
  const html = render(<DueBlockView list={list([], { runs_unreadable: true, runs_code: "runs_unreadable", runs_words: "The run history file cannot be read, so Observer cannot tell when the last pen test ran." })} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />);
  assert.match(html, /data-testid="assess-due-notice"/);
  assert.match(html, /data-fix="due_runs_unreadable"/);
});

test("with nothing due, nothing hidden and nothing unchecked the block is empty", () => {
  const quiet: DueProject = { hash: "z", name: "z", on_disk: true, verdict: { state: "not_due", code: "up_to_date", words: "Nothing is due.", days: 3 } };
  assert.equal(render(<DueBlockView list={list([quiet])} state={DUE_QUIET} onChange={noop} onCheckAgain={noop} />), "");
});

test("a change an agent asked for says it was held and that nothing changed", () => {
  const html = render(<DueBlockView list={list([due("a", "last pen test 41 days ago")])} state={{ busy: "", held: "a", err: null }} onChange={noop} onCheckAgain={noop} />);
  assert.match(html, /data-testid="assess-due-held"/);
  assert.match(html, /data-fix="due_confirm_required"/);
  assert.ok(text(html).includes("Nothing was changed"));
});

test("the Overview line names two projects, counts the rest, and is empty when none is Due", () => {
  const three = list([due("a", "last pen test 41 days ago"), due("b", "a newer release v1.1.0 exists"), due("c", "last pen test 50 days ago")]);
  const html = render(<DueLineView list={three} state={DUE_QUIET} onChange={noop} />);
  assert.match(html, /data-testid="overview-due"/);
  assert.equal((html.match(/data-testid="overview-due-project"/g) ?? []).length, 2);
  assert.ok(text(html).includes("and 1 more"));
  assert.match(html, /data-testid="assess-due-beta-mark"/);
  assert.match(html, /href="\/code-security\?tab=assessments&amp;due=a"/);
  assert.match(html, /data-testid="assess-due-later"/);
  const hidden = list([due("a", "last pen test 41 days ago", { verdict: { state: "reminded", code: "reminded_later", words: "w", days: 41 } })]);
  assert.equal(render(<DueLineView list={hidden} state={DUE_QUIET} onChange={noop} />), "");
  assert.equal(render(<DueLineView list={list([])} state={DUE_QUIET} onChange={noop} />), "");
});

test("the Settings list holds each hidden or turned off reminder with its undo", () => {
  const reminded = due("b", "x", { remind_until: "2026-12-22T09:00:00Z", verdict: { state: "reminded", code: "reminded_later", words: "w", days: 41 } });
  const off = due("c", "x", { off: true, verdict: { state: "off", code: "turned_off", words: "w", days: 4 } });
  const html = render(<DueUndoView list={list([reminded, off, due("d", "x")])} state={DUE_QUIET} onChange={noop} />);
  assert.equal((html.match(/data-testid="code-security-due-row"/g) ?? []).length, 2);
  assert.match(html, /data-testid="code-security-due-show"/);
  assert.match(html, /data-testid="code-security-due-on"/);
  const none = render(<DueUndoView list={list([due("d", "x")])} state={DUE_QUIET} onChange={noop} />);
  assert.match(none, /data-testid="code-security-due-none"/);
});

test("the start form opens on the ready plan: every named address, the same choices, and the sub-agents choice off with a sentence when the last run had it on", () => {
  const plan: DuePlan = {
    project: { project_root_hash: "h1", name: "shop", root_path: "/work/shop", on_disk: true },
    kind: "pentest_local",
    has_plan: true,
    last_run_id: "run1",
    target: "http://127.0.0.1:3000/",
    target_name: "web",
    start: "npm run dev",
    more: [{ name: "api", url: "http://127.0.0.1:4000/", start: "none" }],
    addresses: [],
    sub_agents: false,
    sub_agents_was: true,
    notes: ["The agent's own sub-agents are off in this plan. The last pen test had them on, and a run never keeps that choice by itself, so tick it again if you want it."],
  };
  const kind = { id: "pentest_local", title: "Pen test", mode: "Sandboxed", summary: "s", sandbox: "none", launchable: true, multi_target: true, sub_agents: true, target: "required" } as unknown as AssessKind;
  const html = render(
    <AssessPlanDialog
      kind={kind}
      ready={dueReadyOf(plan)}
      projects={[{ project_root_hash: "h1", root_path: "/work/shop", name: "shop" } as never]}
      launch
      readKey="t"
      onClose={noop}
    />,
  );
  assert.match(html, /data-testid="assess-ready"/);
  assert.ok(text(html).includes("The same plan as the last pen test"));
  assert.ok(text(html).includes("Nothing has started"));
  // A project with no pen test has no last plan to repeat: the title and the sentence say so.
  const first = render(
    <AssessPlanDialog
      kind={kind}
      ready={dueReadyOf({ ...plan, has_plan: false, last_run_id: "", target: "", more: [], notes: [] })}
      projects={[{ project_root_hash: "h1", root_path: "/work/shop", name: "shop" } as never]}
      launch
      readKey="t2"
      onClose={noop}
    />,
  );
  assert.ok(text(first).includes("A plan for this project"));
  assert.equal(text(first).includes("The same plan as the last pen test"), false);
  assert.ok(text(first).includes("This project has no pen test to repeat"));
  assert.ok(text(html).includes("sub-agents are off in this plan"));
});
