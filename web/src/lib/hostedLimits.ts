// hostedLimits.ts holds the hosted spend limits' "set" flags for the Hosted
// sandboxes panel. The time-limited rows (E2B, Modal, Vercel and the rest)
// use the built-in 60 and 240 minutes whether or not config.toml sets them,
// but a kept-alive row (SandHold) applies a limit only when it is set
// (internal/config KeptAliveLimits). The save writes only changed values, so
// a pick marks its key set and the daemon writes it even at the built-in
// value (internal/intelligence/dashboard terminal_sandbox_config_limitsset.go).

// HostedLimitKey names the two limits.
export type HostedLimitKey = "max_run_minutes" | "daily_box_minutes";

// HostedLimitsSet is which limits config.toml (or an organization pin) sets.
export type HostedLimitsSet = Record<HostedLimitKey, boolean>;

// HostedLimits is the part of the hosted block these helpers read.
// kept_alive_limits (read-only, from the daemon) is what SandHold actually
// applies: an organization pin's own number, else a value config.toml sets,
// else 0 for no limit. It differs from the value shown when a pin above the
// built-in value is in force (a pin only lowers the value the time-limited
// rows use, so they keep 240 while SandHold applies the pin's 1000).
export type HostedLimits = Record<HostedLimitKey, number> & {
  limits_set?: HostedLimitsSet;
  kept_alive_limits?: Record<HostedLimitKey, number>;
};

// setHostedLimit sets one limit and marks it set. A block from a daemon that
// sends no flags gets none back. A pick is what SandHold then applies (a
// pinned limit cannot be picked).
export function setHostedLimit<T extends HostedLimits>(value: T, key: HostedLimitKey, n: number): T {
  const next = { ...value, [key]: n };
  if (value.limits_set) next.limits_set = { ...value.limits_set, [key]: true };
  if (value.kept_alive_limits) next.kept_alive_limits = { ...value.kept_alive_limits, [key]: n };
  return next;
}

const NO_LIMIT =
  "Not set in config.toml, so SandHold applies no limit here (its box keeps alive up to its own lifetime limit). Choose a value, this one included, to apply it to SandHold too.";

// hostedLimitNote says what SandHold applies for the limit, or null when
// SandHold is not selected or the daemon sent nothing to tell. timeLimited
// says whether a time-limited row is selected too (the value shown is then
// theirs).
export function hostedLimitNote(value: HostedLimits, key: HostedLimitKey, sandhold: boolean, timeLimited = true): string | null {
  if (!sandhold) return null;
  const kept = value.kept_alive_limits?.[key];
  if (kept === undefined) {
    // An older daemon: only the flag is known.
    if (!value.limits_set) return null;
    return value.limits_set[key] ? "Set, so SandHold applies it too, to its kept-alive box." : NO_LIMIT;
  }
  if (kept <= 0) return NO_LIMIT;
  if (kept === value[key]) return `SandHold applies ${kept} min to its kept-alive box.`;
  return timeLimited
    ? `SandHold applies ${kept} min to its kept-alive box (your organization's limit); the ${value[key]} min shown is what the time-limited rows use.`
    : `SandHold applies ${kept} min to its kept-alive box (your organization's limit), not the ${value[key]} min shown.`;
}
