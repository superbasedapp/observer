// Component tests of the live recording (security gap closure plan, lane A3),
// rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs, no DOM). They prove the components render what
// the model answer carries, in the server's words: the label, the reason a run
// is not recorded, and how a request of the agent's log stands against the
// recording, with none of the words that read as a clearance.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AssessRecordingContext, RecordingBlock, RecordingLabel, RecordingProbeLine } from "@/components/secassess/AssessRecording";
import { clearanceRegExp, parseClearanceList } from "@/lib/secAssessBanned";
import { recordingLabel, recordingProbeLabel, recordingTone, type RecordingView } from "@/lib/secAssessRecording";

function text(html: string): string {
  return html
    .replace(/<[^>]*>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
}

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

const RECORDED: RecordingView = {
  state: "recorded",
  text: "Recorded by Observer outside the box",
  unreadable: 1,
  unreadable_text: "1 connection was not readable in the recording (1 encrypted (HTTPS)).",
  chain_intact: true,
  counters: { kernel_packets: 158, kernel_drops: 0, queue_drops: 0, connections: 11, requests: 10, gaps: 0, gap_bytes: 0, midstream: 0, evicted: 0, fragments: 0, malformed: 0, other_port: 0, dropped_lines: 0 },
  probes: [
    { id: "p1", state: "held", words: "The recording holds this request and an answer with status 200.", status: 200 },
    { id: "p2", state: "none", words: "The recording is whole and holds no such request. The agent's log lists a request the recording did not see." },
  ],
  note: "Observer recorded the traffic to the app's port from outside the box.",
};

const NOT_RECORDED: RecordingView = {
  state: "not_recorded",
  text: "Not recorded",
  detail: "Recording was switched off in the settings for this run.",
  chain_intact: false,
  note: "Observer recorded the traffic to the app's port from outside the box.",
};

function render(view: RecordingView | undefined, el: ReactElement): string {
  return renderToStaticMarkup(<AssessRecordingContext.Provider value={view}>{el}</AssessRecordingContext.Provider>);
}

test("a recorded run shows its label, counts and each request's standing", () => {
  const html = render(
    RECORDED,
    <>
      <RecordingBlock />
      <RecordingProbeLine id="p1" />
      <RecordingProbeLine id="p2" />
    </>,
  );
  const t = text(html);
  assert.match(t, /Recorded by Observer outside the box/);
  assert.match(t, /10 requests decoded in 11 connections/);
  assert.match(t, /1 connection was not readable/);
  assert.match(t, /Request and answer in the recording/);
  assert.match(t, /Not seen in the recording/);
  assert.doesNotMatch(t, BANNED);
});

test("a run that is not recorded says so and shows no counts or chain", () => {
  const html = render(NOT_RECORDED, <RecordingBlock />);
  const t = text(html);
  assert.match(t, /Not recorded/);
  assert.match(t, /switched off in the settings/);
  assert.doesNotMatch(t, /hash chain/);
  assert.doesNotMatch(t, BANNED);
  assert.equal(recordingTone("not_recorded"), "neutral");
});

test("a run started without a recording reads Not recorded with the reason in the same line, never as recorded", () => {
  const why = "The recorder could not start on this machine: the recorder could not bring the loopback up in its network space (operation not permitted)";
  const view: RecordingView = {
    state: "not_recorded",
    text: "Not recorded",
    detail: `${why}.`,
    words: `Not recorded: ${why}`,
    code: "record_probe_failed",
    chain_intact: false,
    note: "Observer recorded the traffic to the app's port from outside the box.",
  };
  assert.equal(recordingLabel(view), `Not recorded: ${why}`);
  const block = text(render(view, <RecordingBlock />));
  assert.match(block, /Not recorded: The recorder could not start on this machine/);
  assert.equal(block.match(/could not start on this machine/g)?.length, 1, "the reason is said once, not again as a second line");
  assert.doesNotMatch(block, /Recorded by Observer/);
  assert.doesNotMatch(block, BANNED);
  const label = text(render(view, <RecordingLabel />));
  assert.match(label, /Not recorded: The recorder could not start/);
  assert.doesNotMatch(label, BANNED);
  // An older answer with no words still carries the reason in the one line.
  assert.equal(recordingLabel(NOT_RECORDED), "Not recorded: Recording was switched off in the settings for this run");
  assert.equal(recordingLabel(RECORDED), "Recorded by Observer outside the box");
});

test("without a recording view nothing renders", () => {
  assert.equal(render(undefined, <RecordingBlock />), "");
  assert.equal(render(undefined, <RecordingLabel />), "");
  assert.equal(render(RECORDED, <RecordingProbeLine id="nope" />), "");
  assert.equal(recordingProbeLabel("unknown"), "The recording cannot say");
});
