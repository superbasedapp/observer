// Which TypeScript runner covers each section of
// sdk/contract/collector-cases.json. Both runners import this list, and
// each fails when a section that names TypeScript has no runner.
//
// - core: sdk/typescript/test/collectors.test.mjs (the rules, with a stand-in add-on)
// - apm: sdk/typescript-apm/test/collectors.test.mjs (end to end: the real
//   add-on, a stub gateway, OTLP JSON on the wire)
// - weight: sdk/typescript/test/weight.test.mjs (the install-weight gate)
export const COLLECTOR_SECTIONS = {
  core: [
    "options",
    "log_modes",
    "level_mapping",
    "rate_cap",
    "dedup",
    "drop_summary",
    "self_loop_guard",
    "exceptions",
    "stacktrace_cap",
    "content",
    "addon",
    "diagnostics",
  ],
  apm: [
    "level_mapping",
    "log_modes",
    "log_record",
    "uncaught",
    "content",
    "destination",
    "export_refusals",
    "serverless",
    "runtime_metrics",
    "addon",
  ],
  weight: ["install_weight"],
};

/** The sections of the case file that name TypeScript (a section's sdks, or any case's). */
export function typescriptSections(cases) {
  const out = [];
  for (const [name, sec] of Object.entries(cases)) {
    if (name.startsWith("_") || !sec || typeof sec !== "object") continue;
    if ((sec.sdks ?? []).includes("typescript")) out.push(name);
  }
  return out.sort();
}
