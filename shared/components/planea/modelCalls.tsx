import { compact } from "../../lib/displayFormat";
import { Button } from "../../primitives/Button";
import { Toggle } from "../../primitives/Toggle";

// The AI apps trace pages' model-call filter (FB-TRACES, triage v1.44 item
// 9), on the machine (Traces, App sessions, End users) and the org (the AI
// apps explorer). An app traced in attached mode sends every span its tracer
// makes, so the lists fill with HTTP and socket requests that made no model
// call. The pages show the traces that made a model call by default and say
// how many they hid, with one switch to show the rest: nothing is hidden
// silently, and nothing is dropped (the server keeps every span and filters
// at read time). "Made a model call" is the complement of the "No model
// calls" cost label.

/** The view: only traces that made a model call (the default), or every
 *  trace. */
export type ModelCallsView = "with" | "any";

/** The views, the default first (for a URL enum reader). */
export const MODEL_CALLS_VIEWS: readonly ModelCallsView[] = ["with", "any"];

/** The URL and API query parameter. */
export const MODEL_CALLS_PARAM = "model_calls";

/** modelCallsFromParam reads the page's URL value: "any" shows every trace;
 *  anything else, absence included, is the default "with". */
export function modelCallsFromParam(v: string | null | undefined): ModelCallsView {
  return v === "any" ? "any" : "with";
}

/** modelCallsUrlValue is what the page writes to its URL: the default is
 *  the parameter's absence, so a plain link keeps the default. */
export function modelCallsUrlValue(view: ModelCallsView): string {
  return view === "any" ? "any" : "";
}

/** modelCallsHiddenCount is how many traces the default view hid, or 0 when
 *  the view shows every trace or the server did not say (an older daemon). */
export function modelCallsHiddenCount(view: ModelCallsView, hidden: number | null | undefined): number {
  return view === "with" && typeof hidden === "number" && hidden > 0 ? hidden : 0;
}

/** modelCallsToggleText is the switch's words: the action, then how many
 *  traces it would bring back while any are hidden. */
export function modelCallsToggleText(view: ModelCallsView, hidden: number | null | undefined): string {
  const n = modelCallsHiddenCount(view, hidden);
  return n > 0 ? `Show traces without model calls (${compact(n)} hidden)` : "Show traces without model calls";
}

/** modelCallsHiddenSentence says, for an empty list or a subtitle, how many
 *  traces without model calls the default view hid ("" when none). */
export function modelCallsHiddenSentence(view: ModelCallsView, hidden: number | null | undefined): string {
  const n = modelCallsHiddenCount(view, hidden);
  if (n === 0) return "";
  return n === 1 ? "1 trace without model calls is hidden." : `${compact(n)} traces without model calls are hidden.`;
}

const TOGGLE_HINT =
  "Traces with no model call, such as the HTTP and socket requests your app's tracer also sends. They are hidden by default and still stored.";

/** ModelCallsToggle is the filter row's switch: off shows only the traces
 *  that made a model call (the default) and how many it hid; on shows
 *  every trace. */
export function ModelCallsToggle({
  view,
  hidden,
  onChange,
  className,
}: {
  view: ModelCallsView;
  /** How many traces the default view hid (the route's model_calls_hidden). */
  hidden?: number | null;
  onChange: (view: ModelCallsView) => void;
  className?: string;
}) {
  const n = modelCallsHiddenCount(view, hidden);
  return (
    <span className={className} title={TOGGLE_HINT} data-testid="model-calls-toggle">
      <Toggle
        on={view === "any"}
        onChange={(on) => onChange(on ? "any" : "with")}
        label={
          <span>
            Show traces without model calls
            {n > 0 && <span className="text-fg-3"> ({compact(n)} hidden)</span>}
          </span>
        }
      />
    </span>
  );
}

/** ModelCallsShowHidden is the call to action under an empty list whose
 *  traces the default view hid: one button that shows them. Renders
 *  nothing when none are hidden. */
export function ModelCallsShowHidden({
  view,
  hidden,
  onShow,
}: {
  view: ModelCallsView;
  hidden?: number | null;
  onShow: () => void;
}) {
  if (modelCallsHiddenCount(view, hidden) === 0) return null;
  return (
    <div className="flex justify-center">
      <Button variant="secondary" size="sm" onClick={onShow}>
        Show traces without model calls
      </Button>
    </div>
  );
}
