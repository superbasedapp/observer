import { Link } from "react-router-dom";
import { useCatalogRow } from "@/lib/useComponents";
import { distrosWith, stateCopy, type ComponentStateName } from "@/lib/componentState";
import { notInBuildStep, notInBuildWhy, pageGuidance } from "@/lib/appsSeam";
import { GuidanceEmptyState } from "@/components/GuidanceNotice";

// NotInstalled: the page-level (and panel-level) state for a surface whose
// component is not active on this machine (modular packaging plan 7.3),
// generalised from ObsDisabled. Since the apps seam (contract 2.9, D8) every
// such page stays in the nav and this state follows the one copy rule: why
// (lib/unavailableGuidance.ts), the next step with the command for this OS, and a deep
// link. "Not in this build" offers the install step; "installed but off"
// keeps the component's own row on Settings > Components as the action, and
// in app-only mode a coding page says so and how to capture coding agents
// again.
export function NotInstalled({
  component,
  state = "available",
  variant = "card",
  navId = "",
  appsOnly = false,
}: {
  /** The catalog component id. */
  component: string;
  /** Its resolver state; anything but absent and blocked reads as inactive. */
  state?: ComponentStateName | string;
  variant?: "card" | "inline";
  /** The page's nav id (decides whether it is a coding page). */
  navId?: string;
  /** App-only edge mode is in force (apps status apps_only_effective). */
  appsOnly?: boolean;
}) {
  const row = useCatalogRow(component);
  const title = row?.title ?? component;
  const s: ComponentStateName = state === "absent" || state === "blocked" ? state : "available";
  const distros = distrosWith(row);
  const g = pageGuidance({ navId, component, componentState: s, appsOnly });
  const detail = (
    <>
      <span className="block">{stateCopy(s, title, distros)}</span>
      {row?.about && <span className="mt-1 block">{row.about}</span>}
    </>
  );
  if (g.kind === "not_in_build") {
    const step = notInBuildStep(component, distros);
    return (
      <div data-testid="not-installed" data-component={component}>
        <GuidanceEmptyState
          state={g.state}
          why={notInBuildWhy(component, title)}
          next={step.next}
          command={step.command}
          detail={detail}
          variant={variant}
        />
      </div>
    );
  }
  const state2 = g.kind === "switched_off" ? g.state : "coding_off";
  return (
    <div data-testid="not-installed" data-component={component}>
      <GuidanceEmptyState
        state={state2}
        detail={detail}
        variant={variant}
        action={
          <div className="text-center">
            <Link
              to={`/settings/components?component=${encodeURIComponent(component)}`}
              className="inline-block rounded-2 border border-accent/40 bg-accent-soft px-3 py-1.5 text-[12px] font-semibold text-accent hover:opacity-90"
            >
              {s === "available" ? `Turn ${title} on in Settings > Components` : "Open Settings > Components"}
            </Link>
          </div>
        }
      />
    </div>
  );
}
