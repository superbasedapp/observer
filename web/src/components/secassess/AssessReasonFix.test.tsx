// Component tests of "what to do" under a reason on the security assessment
// screens (operator rule 2026-12-15: no dead ends), rendered with
// react-dom/server under node's test runner (no DOM). A click cannot be
// simulated here; what a click sends is the same route and confirm token a
// person uses today (pinned in the Go end-to-end tests). These prove each
// screen shows the action next to its reason: the replay and close blocks, the
// recording block, and the API test's plan and results.

import { test } from "node:test";
import assert from "node:assert/strict";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { AssessReasonFix } from "@/components/secassess/AssessReasonFix";
import { AssessReplayBlock, AssessReplayContext, type AssessReplayContextValue } from "@/components/secassess/AssessReplay";
import { AssessRecordingContext, RecordingBlock } from "@/components/secassess/AssessRecording";
import { assessLaunchRefusalNote } from "@/lib/secAssess";
import type { RecordingView } from "@/lib/secAssessRecording";
import { closesByFinding } from "@/lib/secAssessReplay";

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

function ctx(over: Partial<AssessReplayContextValue> = {}): AssessReplayContextValue {
  return { runId: "00000000000000b2", enabled: true, byFinding: new Map(), state: { available: true }, closes: new Map(), anyRunning: false, reload: () => undefined, ...over };
}

test("replay screen: a replay that cannot start shows its reason and the place that fixes it", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ state: { available: false, code: "sandbox_unavailable", words: "This machine cannot start a fresh box: bubblewrap is missing, too old, or not allowed to make a private network, so nothing was replayed." } })}>
      <AssessReplayBlock finding="PT-01" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-testid="assess-replay-unavailable"/);
  assert.match(html, /data-fix="replay_sandbox_unavailable"/);
  assert.match(html, /data-place="terminal_sandbox"/);
  assert.match(html, /data-button="recheck"/);
  console.log("replay example:", text(html));
});

test("replay screen: a machine that cannot replay says so plainly, with no link and no button", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ state: { available: false, code: "platform_unsupported", words: "A fresh box needs Linux or WSL2, and this machine is neither, so nothing was replayed." } })}>
      <AssessReplayBlock finding="PT-01" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-who="nobody"/);
  assert.doesNotMatch(html, /assess-reason-fix-actions/);
});

test("close block: not tracked offers the import, a stale replay offers Replay again, a hidden credential says it cannot be replayed", () => {
  const withClose = (code: string, words: string) =>
    render(
      <AssessReplayContext.Provider value={ctx({ byFinding: new Map([["PT-01", [{ id: "rp1", finding: "PT-01", state: "replayed", words: "x", chain: { intact: true, entries: 3 } } as never]]]), closes: closesByFinding([{ finding: "PT-01", offered: false, code, words, status: "open" }]) })}>
        <AssessReplayBlock finding="PT-01" />
      </AssessReplayContext.Provider>,
    );
  const tracked = withClose("not_tracked", "This finding is not tracked in findings, so it cannot be closed here.");
  assert.match(tracked, /data-fix="close_not_tracked"/);
  assert.match(tracked, /data-button="import"/);
  const stale = withClose("replay_stale", "A later test found this again after the replay, so the replay no longer shows it is gone. Replay it again.");
  assert.match(stale, /data-button="replay"/);
  assert.match(text(stale), /Replay again/);
  const hidden = withClose("hidden_credential", "A request of this finding carries a credential or secret that Observer hid when it stored it.");
  assert.match(hidden, /data-who="nobody"/);
  assert.match(text(hidden), /on purpose/);
  console.log("close example:", text(tracked));
});

test("close block: a finding a replay closed offers the undo", () => {
  const html = render(
    <AssessReplayContext.Provider value={ctx({ byFinding: new Map([["PT-01", [{ id: "rp1", finding: "PT-01", state: "replayed", words: "x", chain: { intact: true, entries: 3 } } as never]]]), closes: closesByFinding([{ finding: "PT-01", offered: false, status: "not_reproduced", closed: { replay: "rp1", run: "r", replay_at: "2026-12-15T10:00:00Z" }, notice: "Closed by a replay." }]) })}>
      <AssessReplayBlock finding="PT-01" />
    </AssessReplayContext.Provider>,
  );
  assert.match(html, /data-fix="ui_closed_by_replay"/);
  assert.match(html, /data-button="reopen"/);
});

const NOT_RECORDED: RecordingView = {
  state: "not_recorded",
  text: "Not recorded",
  detail: "Recording was switched off in the settings for this run.",
  code: "record_off",
  chain_intact: false,
  note: "Observer recorded the traffic to the app's port from outside the box.",
};

test("recording screen: a run that was not recorded links the setting that switches recording on", () => {
  const html = render(
    <AssessRecordingContext.Provider value={NOT_RECORDED}>
      <RecordingBlock />
    </AssessRecordingContext.Provider>,
  );
  assert.match(html, /data-fix="record_off"/);
  assert.match(html, /data-setting="security.assessments.record"/);
  console.log("recording example:", text(html));
});

test("recording screen: an incomplete recording links the size limit; a machine that cannot record says so with no link", () => {
  const lost = render(
    <AssessRecordingContext.Provider value={{ ...NOT_RECORDED, state: "incomplete", text: "Recording incomplete", code: "record_lost", detail: "The recording lost 3 lines." }}>
      <RecordingBlock />
    </AssessRecordingContext.Provider>,
  );
  assert.match(lost, /data-setting="security.assessments.record_max_mib"/);
  const platform = render(
    <AssessRecordingContext.Provider value={{ ...NOT_RECORDED, code: "record_platform", detail: "Recording is not available on this system: it runs on Linux and WSL2 only." }}>
      <RecordingBlock />
    </AssessRecordingContext.Provider>,
  );
  assert.match(platform, /data-who="nobody"/);
  assert.doesNotMatch(platform, /assess-reason-fix-actions/);
});

test("API test plan: a refused address jumps to its field; a check that needs an account jumps to the accounts", () => {
  const base = render(<AssessReasonFix fix="api_base_not_loopback" buttons={{ edit_base: { run: () => undefined } }} />);
  assert.match(base, /data-button="edit_base"/);
  const acct = render(<AssessReasonFix fix="api_needs_accounts" compact buttons={{ focus_accounts: { run: () => undefined } }} />);
  assert.match(acct, /data-button="focus_accounts"/);
  assert.doesNotMatch(acct, /assess-reason-fix-text/);
  const kc = render(<AssessReasonFix fix="api_apitest_account" />);
  assert.match(kc, /data-who="nobody"/);
  assert.match(text(kc), /keychain/);
  console.log("api plan example:", text(base));
});

test("API test results: a check that was not made says what to change and offers the plan or the setting", () => {
  const limit = render(<AssessReasonFix fix="apires_limit" buttons={{ open_plan: { run: () => undefined }, close: { run: () => undefined } }} />);
  assert.match(limit, /data-setting="security.assessments.api_max_requests"/);
  assert.match(limit, /data-button="open_plan"/);
  const noAdmin = render(<AssessReasonFix fix="apires_needs_admin" buttons={{ open_plan: { run: () => undefined } }} />);
  assert.match(noAdmin, /data-button="open_plan"/);
  const everything = render(<AssessReasonFix fix="apires_answers_everything" />);
  assert.match(everything, /data-who="nobody"/);
  console.log("api results example:", text(limit));
});

test("a button the screen does not supply is not drawn, and an unknown key renders nothing", () => {
  const html = render(<AssessReasonFix fix="replay_send_failed" buttons={{}} />);
  assert.doesNotMatch(html, /data-button=/);
  assert.equal(render(<AssessReasonFix fix="replay_no_such_reason" />), "");
});

test("launch refusal: a refused recording carries the link to the setting into the New Terminal dialog", () => {
  const note = assessLaunchRefusalNote({ status: 409, body: JSON.stringify({ error: "The host network tier shares this machine's network.", code: "record_refused" }) });
  assert.ok(note && typeof note !== "string");
  assert.equal(note.settings?.href, "/settings?section=guard#security.assessments.record");
  assert.match(note.settings?.label ?? "", /Code security/);
  assert.equal(assessLaunchRefusalNote({ status: 409, body: JSON.stringify({ error: "x", code: "brand_new" }) }), "X.");
  assert.equal(assessLaunchRefusalNote({ status: 500, body: "" }), null);
});

test("recording screen: a recorder that could not start offers the sandbox check, the setting and the choice to run without one", () => {
  const view: RecordingView = {
    state: "not_recorded",
    text: "Not recorded",
    detail: "The recorder could not start on this machine: it could not open a packet socket.",
    words: "Not recorded: The recorder could not start on this machine: it could not open a packet socket",
    code: "record_probe_failed",
    chain_intact: false,
    note: "",
  };
  const html = render(
    <AssessRecordingContext.Provider value={view}>
      <RecordingBlock />
    </AssessRecordingContext.Provider>,
  );
  assert.match(html, /data-fix="record_probe_failed"/);
  assert.match(html, /data-place="terminal_sandbox"/);
  assert.match(html, /data-setting="security.assessments.record"/);
  assert.match(text(html), /Not recorded: The recorder could not start on this machine/);
  assert.match(text(html), /Run without recording/);
  const bare = render(<AssessReasonFix fix="record_probe_failed" />);
  assert.match(bare, /data-who="you"/);
});
