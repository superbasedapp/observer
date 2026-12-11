// ModelRouteField.tsx is the "Model route" picker of the Hosted sandboxes
// panel (SandHold phase 3): whether a hosted run asks for the organization's
// AI gateway as its model route. It edits [terminal.sandbox.hosted].model_route;
// the panel mounts it with one line and owns the save. The internal names
// appear only under "Technical details".

import { ComboChip } from "@/components/primitives";
import { HelpTooltip } from "@shared/primitives/HelpTooltip";

// MODEL_ROUTES are the picker's values in the order offered; "usual" stands
// for the saved "" (the default: the route the key's custody gives).
export const MODEL_ROUTES = [
  { value: "usual", label: "The usual route for where the key sits (default)" },
  { value: "gateway", label: "Your organization's AI gateway (beta)" },
];

// modelRouteValue is the value the picker shows for a saved one.
export function modelRouteValue(v: string | undefined): string {
  return v === "gateway" ? v : "usual";
}

export function ModelRouteField({
  value,
  disabled,
  onChange,
}: {
  value: string | undefined;
  disabled: boolean;
  onChange: (next: string) => void;
}) {
  const current = modelRouteValue(value);
  return (
    <div className="space-y-1" data-testid="sandbox-hosted-model-route">
      <span id="sandbox-hosted-model-route" className="block font-medium text-fg-1">
        Model route
        <HelpTooltip
          technical
          subject="model route"
          content='[terminal.sandbox.hosted].model_route = "" | gateway; gateway: a key for that run only, held by the sandbox service and put into requests to the gateway host (headers and body; the box environment shows a placeholder), the box limited to the gateway host; the gateway redacts its own key from what it receives. Off for SandHold (BoundCredentials false) until a live node check. `observer sandbox hosted route --ask-org` says whether it is available and why not.'
          className="ml-1 align-middle"
        />
      </span>
      <ComboChip
        label="Model route"
        labelledBy="sandbox-hosted-model-route"
        hideTriggerLabel
        fullWidth
        value={current}
        disabled={disabled}
        onChange={(v) => onChange(v === "usual" ? "" : v)}
        options={MODEL_ROUTES.map((o) => ({ value: o.value, label: <span>{o.label}</span>, searchable: o.label }))}
        buttonValueRender={() => <span>{MODEL_ROUTES.find((o) => o.value === current)?.label ?? current}</span>}
      />
      <span className="block text-[11px] text-fg-3">
        With the gateway, the agent&apos;s model calls go to your organization&apos;s AI gateway with a key made for that run
        only. The key is held by the sandbox service, which puts it into the agent&apos;s requests to the gateway (the
        agent&apos;s environment shows a placeholder), and the box can reach only the gateway. It works on a machine your
        organization manages, when your organization has turned it on, on a sandbox service that can hold the key, for an
        agent whose base address superbased can set. No sandbox service offers it in this release, so a launch that asks
        for it is refused with the reason; it never uses another route instead.
      </span>
    </div>
  );
}
