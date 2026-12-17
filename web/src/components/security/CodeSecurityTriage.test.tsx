// Component tests of the Findings tab's sorting card (pages/codesecurity/
// TriageCard.tsx), rendered with react-dom/server under node's test runner
// (scripts/test-components.mjs). They pin the v1.50.0 review's WEB-1: the
// previous project's preview, example prompt and count never show under a
// newly chosen project; the card says it is reading (Run disabled), or why
// the read failed with a retry.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { ApiError } from "@/lib/api";
import {
  TriageCardView,
  triageProjectFor,
  triageReadError,
  type TriagePreview,
  type TriageResponse,
  type TriageState,
} from "@/pages/codesecurity/TriageCard";

const A = "aaaaaaaa00000000";
const B = "bbbbbbbb11111111";
const projects = [
  { project_root_hash: A, label: "app-a" },
  { project_root_hash: B, label: "app-b" },
];
const state: TriageState = {
  selected: true,
  model: "m1",
  endpoint: "http://127.0.0.1:11434/v1",
  hosting: "local",
  accepted: true,
  needed_real: 100,
  labelled_real: 3,
  default_on: false,
};
const previewA: TriagePreview = {
  findings: 7,
  to_send: 7,
  not_sent: [],
  example: { finding_id: "f1", rule_id: "rule.a", path: "a.py", line: 3, prompt: "PROMPT OF PROJECT A" },
};
const readA: TriageResponse = { state, confirm_token: "t", project: { project_root_hash: A, name: "app-a", preview: previewA } };

function render(props: { preview?: TriagePreview; projectLoading?: boolean; projectError?: string | null }) {
  return renderToStaticMarkup(
    <MemoryRouter>
      <TriageCardView
        state={state}
        projects={projects}
        project={B}
        onProject={() => {}}
        preview={props.preview}
        projectLoading={props.projectLoading}
        projectError={props.projectError}
        onRetry={() => {}}
        busy={false}
        error={null}
        onAccept={() => {}}
        onRevoke={() => {}}
        onRun={() => {}}
        onStop={() => {}}
      />
    </MemoryRouter>,
  );
}

test("a read answers for the chosen project only when fresh and for that project", () => {
  assert.equal(triageProjectFor(readA, A, false), readA.project);
  // Project B is chosen while A's answer is still kept on screen.
  assert.equal(triageProjectFor(readA, B, true), undefined);
  assert.equal(triageProjectFor(readA, B, false), undefined);
  // Even A's own answer is not used while it is flagged stale.
  assert.equal(triageProjectFor(readA, A, true), undefined);
  assert.equal(triageProjectFor(null, A, false), undefined);
});

test("while the chosen project is read: a loading line, no preview, Run disabled", () => {
  const html = render({ projectLoading: true });
  assert.match(html, /Reading what a run would send/);
  assert.doesNotMatch(html, /data-testid="triage-preview"/);
  assert.doesNotMatch(html, /PROJECT A/);
  assert.match(html, /<button[^>]*disabled[^>]*>(?:(?!<\/button>).)*Sort this project/s);
});

test("a failed read says why with a retry, and Run stays disabled", () => {
  const html = render({ projectError: "This dashboard no longer knows this project: scan it again, or choose another." });
  assert.match(html, /data-testid="triage-project-error"/);
  assert.match(html, /Could not read this project: This dashboard no longer knows this project/);
  assert.match(html, />Try again</);
  assert.doesNotMatch(html, /data-testid="triage-preview"/);
  assert.match(html, /<button[^>]*disabled[^>]*>(?:(?!<\/button>).)*Sort this project/s);
});

test("the chosen project's own preview shows and Run is offered", () => {
  const html = render({ preview: previewA });
  assert.match(html, /data-testid="triage-preview"/);
  assert.doesNotMatch(html, /Reading what a run would send/);
  assert.doesNotMatch(html, /<button[^>]*disabled[^>]*>(?:(?!<\/button>).)*Sort this project/s);
});

test("a failed read is plain words, never the raw API line", () => {
  assert.equal(
    triageReadError(new ApiError(404, "/api/security/triage?project=x", '{"error":"unknown_project"}\n')),
    "This dashboard no longer knows this project: scan it again, or choose another.",
  );
  assert.equal(triageReadError(new ApiError(500, "/api/security/triage", '{"error":"disk full"}')), "disk full");
  assert.equal(triageReadError(new Error("network down")), "network down");
});
