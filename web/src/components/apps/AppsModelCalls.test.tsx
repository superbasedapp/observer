// The AI apps trace pages' model-call filter (FB-TRACES): the URL state
// (absent = only traces that made a model call, ?model_calls=any = every
// trace), the switch in the filter row and its hidden-count copy, and the
// empty-list call to action. Rendered with react-dom/server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { renderToStaticMarkup } from "react-dom/server";
import {
  MODEL_CALLS_PARAM,
  ModelCallsShowHidden,
  ModelCallsToggle,
  modelCallsFromParam,
  modelCallsHiddenCount,
  modelCallsHiddenSentence,
  modelCallsToggleText,
  modelCallsUrlValue,
} from "@shared/components/planea/modelCalls";

const noop = () => undefined;

test("URL state: absent or unknown is the default (with); any shows every trace", () => {
  assert.equal(MODEL_CALLS_PARAM, "model_calls");
  assert.equal(modelCallsFromParam(null), "with");
  assert.equal(modelCallsFromParam(undefined), "with");
  assert.equal(modelCallsFromParam(""), "with");
  assert.equal(modelCallsFromParam("with"), "with");
  assert.equal(modelCallsFromParam("bogus"), "with");
  assert.equal(modelCallsFromParam("any"), "any");
});

test("URL state: the default writes nothing, so a plain link keeps it; any round-trips", () => {
  assert.equal(modelCallsUrlValue("with"), "");
  assert.equal(modelCallsUrlValue("any"), "any");
  assert.equal(modelCallsFromParam(modelCallsUrlValue("any")), "any");
  assert.equal(modelCallsFromParam(modelCallsUrlValue("with") || null), "with");
});

test("hidden count: only the default view hides, and only a reported positive count shows", () => {
  assert.equal(modelCallsHiddenCount("with", 12), 12);
  assert.equal(modelCallsHiddenCount("with", 0), 0);
  assert.equal(modelCallsHiddenCount("with", undefined), 0); // an older daemon says nothing
  assert.equal(modelCallsHiddenCount("any", 12), 0);
});

test("copy: the switch says how many are hidden; the sentence agrees in number", () => {
  assert.equal(modelCallsToggleText("with", 12), "Show traces without model calls (12 hidden)");
  assert.equal(modelCallsToggleText("with", 0), "Show traces without model calls");
  assert.equal(modelCallsToggleText("any", 12), "Show traces without model calls");
  assert.equal(modelCallsHiddenSentence("with", 1), "1 trace without model calls is hidden.");
  assert.equal(modelCallsHiddenSentence("with", 30), "30 traces without model calls are hidden.");
  assert.equal(modelCallsHiddenSentence("with", 0), "");
  assert.equal(modelCallsHiddenSentence("any", 30), "");
});

test("ModelCallsToggle: off by default with the hidden count; on shows every trace and no count", () => {
  const off = renderToStaticMarkup(<ModelCallsToggle view="with" hidden={3} onChange={noop} />);
  assert.match(off, /role="switch"/);
  assert.match(off, /aria-checked="false"/);
  assert.match(off, /Show traces without model calls/);
  assert.match(off, /\(3 hidden\)/);
  assert.match(off, /still stored/); // the hint says nothing was dropped

  const on = renderToStaticMarkup(<ModelCallsToggle view="any" hidden={3} onChange={noop} />);
  assert.match(on, /aria-checked="true"/);
  assert.doesNotMatch(on, /hidden\)/);

  const none = renderToStaticMarkup(<ModelCallsToggle view="with" hidden={0} onChange={noop} />);
  assert.doesNotMatch(none, /hidden\)/);
});

test("ModelCallsShowHidden: a button only while the default view hides traces", () => {
  assert.match(renderToStaticMarkup(<ModelCallsShowHidden view="with" hidden={5} onShow={noop} />), /<button[^>]*>.*Show traces without model calls/);
  assert.equal(renderToStaticMarkup(<ModelCallsShowHidden view="with" hidden={0} onShow={noop} />), "");
  assert.equal(renderToStaticMarkup(<ModelCallsShowHidden view="any" hidden={5} onShow={noop} />), "");
});
