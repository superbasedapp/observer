import { Card, Pill } from "@/components/primitives";
import type { FamilyRunState } from "@/lib/scannerProblems";
import type { Tone } from "../../../../shared/lib/tone";
import { FixActions } from "@/components/security/FixActions";

// CheckFamiliesCard is the Coverage tab's "What is checked" (security
// coverage gaps plan docs/plans/security-coverage-gaps-plan-2026-11-13.md
// section 2, recommendation 5.1 of the gap analysis): one row per checking
// family (dependency vulnerabilities, secrets, code rules, IaC, workflow
// lint, passive DAST, licences, package provenance) with the components that
// do the checking and their state, from GET /api/security/coverage's
// families. A family that is not selected is shown, never left out.
//
// "On" means it runs (code security UX pass 2026-12-14, audit P1-7): a
// family the switch turned on whose scanners are not installed, whose
// install the organization blocks, or that waits for the person's accept
// says so ("on · install blocked by your organization"), from the run state
// the tab works out (lib/scannerProblems familyRunState), and names each of
// its scanners that cannot run. The components show by name first, the
// config key as small secondary text (audit P2-7).
//
// Working surface: calm register, zero delight elements.

export type CheckFamilyState = "on" | "off" | "not_selected" | "not_in_build";

export type CheckFamily = {
  family: string;
  label: string;
  components: string[];
  state: CheckFamilyState | string;
  note?: string;
};

// One row per state: its words and its tone. An unknown state reads as its
// own id, neutral.
const FAMILY_STATE: Readonly<Record<string, { words: string; tone: Tone }>> = {
  on: { words: "on", tone: "success" },
  off: { words: "off", tone: "warn" },
  not_selected: { words: "not selected", tone: "neutral" },
  not_in_build: { words: "not in this build", tone: "neutral" },
};

/** familyStateWords is a family state in words, with its tone. */
export function familyStateWords(state: string): { words: string; tone: Tone } {
  return FAMILY_STATE[state] ?? { words: state.replace(/_/g, " ") || "unknown", tone: "neutral" };
}

export function CheckFamiliesCard({
  families,
  stale,
  runState,
  nameOf,
}: {
  families: CheckFamily[] | undefined;
  stale?: boolean;
  /** What an "on" family really does here (null: its switch state says it). */
  runState?: (f: CheckFamily) => FamilyRunState | null;
  /** A component's human name (the catalog title); without it the keys show alone. */
  nameOf?: (component: string) => string;
}) {
  if (!families || families.length === 0) return null;
  const states = families.map((f) => ({ f, run: runState?.(f) ?? null }));
  const on = families.filter((f) => f.state === "on").length;
  const idle = states.filter((s) => s.run && s.run.words !== "on").length;
  // The hint follows the state: off families can be turned on, on-but-idle
  // ones say why on their own row (blocked, not installed, waiting).
  const hint = on < families.length || idle > 0 ? " Each row that is not running says why and where it is turned on." : "";
  const sub = `${on} of ${families.length} checking families on${idle > 0 ? `, ${idle} of them not running here` : ""}.${hint}`;
  return (
    <Card title="What is checked" sub={sub} stale={stale}>
      <ul className="m-0 list-none divide-y divide-line-2 p-0 text-[12.5px]" data-testid="check-families">
        {states.map(({ f, run }) => {
          const st = run ? { words: run.words, tone: run.tone as Tone } : familyStateWords(f.state);
          const names = nameOf ? [...new Set(f.components.map(nameOf))] : [];
          return (
            <li key={f.family} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 py-2" data-family={f.family}>
              <span className="w-48 shrink-0 text-fg-1">{f.label}</span>
              <Pill variant={st.tone} case="none">
                {st.words}
              </Pill>
              <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
                {names.length > 0 && <span className="text-fg-2">{names.join(", ")}</span>}
                <span className="font-mono text-[11px] text-fg-3">{f.components.join(", ")}</span>
              </span>
              {run?.detail.map((d) => (
                <span key={d} className="basis-full text-fg-3" data-testid="check-family-detail">
                  {d}
                </span>
              ))}
              {f.note && <span className="basis-full text-fg-3">{f.note}</span>}
              {f.state !== "on" ? (
                <FixActions family="family" code={f.state} showWords={false} className="basis-full" />
              ) : run && run.words !== "on" ? (
                <FixActions family="family" code="not_running" showWords={false} className="basis-full" />
              ) : null}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
