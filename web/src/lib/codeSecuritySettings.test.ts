import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  CODE_SECURITY_SETTINGS,
  codeSecurityCardVisible,
  codeSecurityFieldPaths,
  codeSecurityHostsDraft,
  codeSecurityHostsFromText,
  codeSecurityHostsProblem,
  codeSecurityHostsToText,
  codeSecurityOptionLabel,
  codeSecurityParse,
  codeSecurityPatch,
  codeSecurityRows,
  codeSecurityValue,
  LLMRT_HOSTS_MAX_ENTRIES,
  LLMRT_HOST_MAX_CHARS,
} from "./codeSecuritySettings.ts";
import type { ComponentsView } from "./componentState.ts";

const retention = CODE_SECURITY_SETTINGS[0];

function view(state: string | null): ComponentsView {
  const components = state === null ? [] : [{ id: "security", state }];
  return { components } as unknown as ComponentsView;
}

test("the card shows only while the security component is active", () => {
  assert.equal(codeSecurityCardVisible(view("active")), true);
  for (const s of ["inactive", "absent", "unknown"]) {
    assert.equal(codeSecurityCardVisible(view(s)), false, s);
  }
  assert.equal(codeSecurityCardVisible(view(null)), false, "no row");
  assert.equal(codeSecurityCardVisible(null), false, "unknown state fails closed");
  assert.equal(codeSecurityCardVisible(undefined), false);
});

test("codeSecurityValue reads only a value the picker offers", () => {
  const rows: [unknown, number | null][] = [
    [{ Security: { Retention: { Days: 365 } } }, 365],
    [{ Security: { Retention: { Days: 90 } } }, 90],
    [{ Security: { Retention: { Days: 7 } } }, null],
    [{ Security: { Retention: { Days: "365" } } }, null],
    [{ Security: {} }, null],
    [{}, null],
    [null, null],
  ];
  for (const [cfg, want] of rows) {
    assert.equal(codeSecurityValue(cfg, retention), want, JSON.stringify(cfg));
  }
});

test("codeSecurityPatch moves one key and refuses a value off the picker", () => {
  assert.deepEqual(codeSecurityPatch(retention, 365, 730), { key: "security.retention.days", value: 730, was: 365 });
  assert.equal(codeSecurityPatch(retention, 365, 365), null);
  assert.equal(codeSecurityPatch(retention, 365, 7), null);
  assert.equal(codeSecurityPatch(retention, null, 730), null);
});

test("every row is complete and keyed under security.", () => {
  for (const r of CODE_SECURITY_SETTINGS) {
    assert.ok(r.key.startsWith("security."), r.key);
    assert.ok(r.values.includes(r.defaultValue), r.key);
    assert.ok(r.label && r.help, r.key);
    // A number carries a unit; an on/off row does not.
    assert.equal(typeof r.defaultValue === "number", r.unit !== "", r.key);
    assert.ok(r.component === "security" || r.component.startsWith("security."), r.key);
  }
  assert.deepEqual(codeSecurityFieldPaths(), [
    "Security.Retention.Days",
    "Security.Deps.InstallWaitMS",
    "Security.Deps.MinPackageAgeH",
    "Security.Deps.IndexDownload",
    "Security.Deps.DBSource",
    "Security.Deps.DBFallbackUpstream",
    "Security.Secrets.WriteCheck",
    "Security.Secrets.CommitCheck",
    "Security.Secrets.PostWriteCapKiB",
    "Security.Deps.UnknownAction",
    "Security.Deps.OnlineUnknownAction",
    "Security.Deps.Provenance",
    "Security.Scanning.QuickScanBudgetS",
    "Security.Scanning.MaxScanStalenessMin",
    "Security.Scanning.MinBlockingSeverity",
    "Security.Scanning.HistoryScanOnEnrol",
    "Security.Scanning.ReflogHoldMaxAgeDays",
    "Security.Scanning.ReflogHoldMaxEntries",
    "Security.Trust.Prelaunch",
    "Security.MCP.Tools",
    "Security.Statusline.Segment",
    "Security.Notify.Critical",
    "Security.Custom.ScheduleHours",
    "Security.Custom.PauseOnBattery",
    "Security.Scan.Opengrep.PostWrite",
    "Security.Scan.Opengrep.CommitDiff",
    "Security.Scan.Opengrep.ScheduleHours",
    "Security.Scan.Opengrep.PauseOnBattery",
    "Security.Scan.Opengrep.Feed",
    "Security.Scan.Opengrep.TaintPass",
    "Security.Scan.Opengrep.TaintPassBudgetSeconds",
    "Security.Scan.Opengrep.TaintPassJobs",
    "Security.Scan.Opengrep.TaintPassMemoryMiB",
    "Security.Feedback.AfterWrite",
    "Security.Assessments.RelaxPentestLocal",
    "Security.Assessments.RelaxRedTeamLocal",
    "Security.Assessments.ScopedApproval",
    "Security.Assessments.MaxNetworkTier",
    "Security.Assessments.RelaxationScope",
    "Security.Assessments.RelaxationMaxMinutes",
    "Security.Assessments.ReportToOrg",
    "Security.Assessments.TimeBoxThreatModelMinutes",
    "Security.Assessments.TimeBoxPentestLocalMinutes",
    "Security.Assessments.TimeBoxRedTeamLocalMinutes",
    "Security.Assessments.TimeBoxAction",
    "Security.Assessments.BoundaryAudit",
    "Security.Assessments.BoxExtraHosts",
    "Security.Assessments.EvidenceRetentionDays",
    "Security.Assessments.TMFrameworks",
    "Security.Assessments.TMMethodExtras",
    "Security.Assessments.PTCategories",
    "Security.Assessments.PromptSelfcheck",
    "Security.Assessments.ImportMinBand",
    "Security.Assessments.FindingsCap",
    "Security.Assessments.RerunDedup",
    "Security.Assessments.ReportValidationToOrg",
    "Security.Assessments.RefMatchWindowLines",
    "Security.Assessments.ModelMaxMiB",
    "Security.Assessments.RefBudgetFiles",
    "Security.Assessments.RefBudgetMiB",
    "Security.Assessments.RefBudgetSeconds",
    "Security.Assessments.Grounding",
    "Security.Assessments.WorkspaceSecretMode",
    "Security.Assessments.PentestRequestBudget",
    "Security.Assessments.PentestPaceRPS",
    "Security.Assessments.ProbeHelper",
    "Security.Assessments.PentestSecondPass",
    "Security.Assessments.DisplayRedaction",
    "Security.Assessments.DiagramMaxNodes",
    "Security.Assessments.DiagramLabelChars",
    "Security.Assessments.LLMRTEnabled",
    "Security.Assessments.LLMRTMaxRequests",
    "Security.Assessments.LLMRTPaceRPS",
    "Security.Assessments.LLMRTMaxOutputTokens",
    "Security.Assessments.LLMRTVariantsPerProbe",
    "Security.Assessments.LLMRTControls",
    "Security.Assessments.LLMRTAllowBilledUpstream",
    "Security.Assessments.LLMRTAllowedHosts",
    "Security.Assessments.LLMRTRequestTimeoutSeconds",
    "Security.Assessments.LLMRTStopAfterErrors",
    "Security.Assessments.BoxEnabled",
    "Security.Assessments.BoxMinIsolation",
    "Security.Assessments.BoxSteps",
    "Security.Assessments.BoxScanMinutes",
    "Security.Assessments.ReplayReadyWaitSeconds",
    "Security.Assessments.ReplayCopyMaxMiB",
    "Security.Assessments.APIMaxRequests",
    "Security.Assessments.APITimeoutSeconds",
    "Security.Assessments.APIMaxBodyKiB",
    "Security.Assessments.Record",
    "Security.Assessments.RecordMaxMiB",
    "Security.Assessments.DueAfterRelease",
    "Security.Assessments.DueAfterDays",
    "Security.Assessments.DueWithoutRun",
    "Security.Licenses.Deny",
    "Security.Licenses.Allow",
    "Security.Licenses.Unknown",
  ]);
});

test("licence list rows pick presets, read nil as none and patch whole lists", () => {
  const deny = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.licenses.deny")!;
  const allow = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.licenses.allow")!;
  const unknown = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.licenses.unknown")!;
  const cfg = (d: unknown) => ({ Security: { Licenses: { Deny: d, Allow: [], Unknown: "ignore" } } });
  // A nil list arrives as null and is the empty preset; a missing key is unknown.
  assert.deepEqual(codeSecurityValue(cfg(null), deny), []);
  assert.equal(codeSecurityValue({ Security: { Licenses: {} } }, deny), null);
  assert.deepEqual(codeSecurityValue(cfg(["network_copyleft", "strong_copyleft"]), deny), ["network_copyleft", "strong_copyleft"]);
  // A hand-set list that is no preset offers no picker.
  assert.equal(codeSecurityValue(cfg(["GPL-3.0-only"]), deny), null);
  assert.equal(codeSecurityValue(cfg([1]), deny), null);
  assert.deepEqual(codeSecurityValue(cfg([]), allow), []);
  assert.equal(codeSecurityValue(cfg([]), unknown), "ignore");
  // Labels and parse go through the joined form the <option> carries.
  assert.equal(codeSecurityOptionLabel(deny, []), "None (default)");
  assert.equal(codeSecurityOptionLabel(allow, ["permissive"]), "Permissive only (MIT, BSD, Apache-2.0)");
  assert.deepEqual(codeSecurityParse(deny, "network_copyleft,strong_copyleft"), ["network_copyleft", "strong_copyleft"]);
  assert.equal(codeSecurityParse(deny, "GPL-3.0-only"), null);
  // A patch carries the whole list; the same list or a non-preset is no patch.
  assert.deepEqual(codeSecurityPatch(deny, [], ["network_copyleft"]), { key: "security.licenses.deny", value: ["network_copyleft"], was: [] });
  assert.equal(codeSecurityPatch(deny, ["network_copyleft"], ["network_copyleft"]), null);
  assert.equal(codeSecurityPatch(deny, [], ["GPL-3.0-only"]), null);
  assert.equal(codeSecurityPatch(unknown, "ignore", "flag")?.value, "flag");
});

test("a row shows only while its owning component is active", () => {
  const v = (ids: [string, string][]) => ({ components: ids.map(([id, state]) => ({ id, state })) }) as unknown as ComponentsView;
  const keys = (rows: readonly { key: string }[]) => rows.map((r) => r.key);
  const all = ["security", "security.deps", "security.secrets"];
  const scanning = [
    "security.scanning.quick_scan_budget_s",
    "security.scanning.max_scan_staleness_min",
    "security.scanning.min_blocking_severity",
    "security.scanning.history_scan_on_enrol",
    "security.scanning.reflog_hold_max_age_days",
    "security.scanning.reflog_hold_max_entries",
  ];
  // The module root's [security.assessments] rows (plan section 13.3): no component of their own, so they show whenever security is active.
  const assessments = [
    "security.assessments.relax_pentest_local",
    "security.assessments.relax_red_team_local",
    "security.assessments.scoped_approval",
    "security.assessments.max_network_tier",
    "security.assessments.relaxation_scope",
    "security.assessments.relaxation_max_minutes",
    "security.assessments.report_to_org",
    "security.assessments.time_box_threat_model_minutes",
    "security.assessments.time_box_pentest_local_minutes",
    "security.assessments.time_box_red_team_local_minutes",
    "security.assessments.time_box_action",
    "security.assessments.boundary_audit",
    "security.assessments.box_extra_hosts",
    "security.assessments.evidence_retention_days",
    "security.assessments.tm_frameworks",
    "security.assessments.tm_method_extras",
    "security.assessments.pt_categories",
    "security.assessments.prompt_selfcheck",
    "security.assessments.import_min_band",
    "security.assessments.findings_cap",
    "security.assessments.rerun_dedup",
    "security.assessments.report_validation_to_org",
    "security.assessments.ref_match_window_lines",
    "security.assessments.model_max_mib",
    "security.assessments.ref_budget_files",
    "security.assessments.ref_budget_mib",
    "security.assessments.ref_budget_seconds",
    "security.assessments.grounding",
    "security.assessments.workspace_secret_mode",
    "security.assessments.pentest_request_budget",
    "security.assessments.pentest_pace_rps",
    "security.assessments.probe_helper",
    "security.assessments.pentest_second_pass",
    "security.assessments.display_redaction",
    "security.assessments.diagram_max_nodes",
    "security.assessments.diagram_label_chars",
    "security.assessments.llmrt_enabled",
    "security.assessments.llmrt_max_requests",
    "security.assessments.llmrt_pace_rps",
    "security.assessments.llmrt_max_output_tokens",
    "security.assessments.llmrt_variants_per_probe",
    "security.assessments.llmrt_controls",
    "security.assessments.llmrt_allow_billed_upstream",
    "security.assessments.llmrt_allowed_hosts",
    "security.assessments.llmrt_request_timeout_seconds",
    "security.assessments.llmrt_stop_after_errors",
    "security.assessments.box_enabled",
    "security.assessments.box_min_isolation",
    "security.assessments.box_steps",
    "security.assessments.box_scan_minutes",
    "security.assessments.replay_ready_wait_seconds",
    "security.assessments.replay_copy_max_mib",
    "security.assessments.api_max_requests",
    "security.assessments.api_timeout_seconds",
    "security.assessments.api_max_body_kib",
    "security.assessments.record",
    "security.assessments.record_max_mib",
    "security.assessments.due_after_release",
    "security.assessments.due_after_days",
    "security.assessments.due_without_run",
  ];
  const root = ["security.retention.days", ...scanning, "security.mcp.tools", "security.statusline.segment", "security.notify.critical", ...assessments];
  assert.deepEqual(keys(codeSecurityRows(v([["security", "active"]]), all)), root);
  assert.deepEqual(keys(codeSecurityRows(v([["security", "active"], ["security.deps", "active"]]), all)), [
    "security.retention.days",
    "security.deps.install_wait_ms",
    "security.deps.min_package_age_h",
    "security.deps.index_download",
    "security.deps.db_source",
    "security.deps.db_fallback_upstream",
    "security.deps.unknown_action",
    "security.deps.online_unknown_action",
    "security.deps.provenance",
    ...scanning,
    "security.mcp.tools",
    "security.statusline.segment",
    "security.notify.critical",
    ...assessments,
    "security.licenses.deny",
    "security.licenses.allow",
    "security.licenses.unknown",
  ]);
  assert.deepEqual(keys(codeSecurityRows(v([["security", "active"], ["security.secrets", "active"]]), all)), [
    "security.retention.days",
    "security.secrets.write_check",
    "security.secrets.commit_check",
    "security.secrets.postwrite_cap_kib",
    ...scanning,
    "security.mcp.tools",
    "security.statusline.segment",
    "security.notify.critical",
    ...assessments,
  ]);
  assert.deepEqual(keys(codeSecurityRows(v([["security", "active"], ["security.deps", "inactive"]]), all)), root);
  assert.deepEqual(codeSecurityRows(null, all), []);
  assert.deepEqual(codeSecurityRows(v([["security", "active"]]), undefined), [], "unknown selection fails closed");
});

test("an install with no [components] block shows no opt-in child's rows", () => {
  // Every compiled module resolves active with no block (componentstate.Legacy),
  // but the daemon's opt-in rule selects none of the opt-in children, so
  // security_selected lists only the root and the default-on children:
  // since lane sec-deps4 (P-036) that includes security.deps and its two
  // scanner children.
  const optIn = ["security.scan.custom", "security.trust", "security.githooks", "security.feedback", "security.scan.opengrep"];
  const offered = ["security", "security.code", "security.secrets", "security.deps", "security.scan.scalibr", "security.scan.osv"];
  const ids = [...offered, ...optIn];
  const legacy = { components: ids.map((id) => ({ id, state: "active" })) } as unknown as ComponentsView;
  const shown = codeSecurityRows(legacy, offered);
  assert.ok(shown.length > 0, "the root's rows still show");
  for (const r of shown) {
    assert.ok(!optIn.includes(r.component), `${r.key} shows for an opt-in child that is not selected`);
  }
  // The offered package checks bring their rows, the index download switch included.
  const keys = shown.map((r) => r.key);
  assert.ok(keys.includes("security.deps.install_wait_ms") && keys.includes("security.deps.index_download"), keys.join());
  // Every child the card has rows for is offered or opt-in.
  for (const r of CODE_SECURITY_SETTINGS) {
    assert.ok(offered.includes(r.component) || optIn.includes(r.component), `${r.key}: ${r.component} is in neither list this test pins`);
  }
  // A block that names security.scan.custom brings its two rows back.
  const named = codeSecurityRows(legacy, [...offered, "security.scan.custom"]).map((r) => r.key);
  assert.ok(named.includes("security.custom.schedule_hours") && named.includes("security.custom.pause_on_battery"), named.join());
  // A block that removes security.deps hides its rows.
  const noDeps = codeSecurityRows(legacy, offered.filter((id) => id !== "security.deps")).map((r) => r.key);
  assert.ok(!noDeps.includes("security.deps.install_wait_ms"));
});

test("on/off rows read, label, parse and patch booleans only", () => {
  const write = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.secrets.write_check")!;
  const cap = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.secrets.postwrite_cap_kib")!;
  assert.equal(codeSecurityValue({ Security: { Secrets: { WriteCheck: false } } }, write), false);
  assert.equal(codeSecurityValue({ Security: { Secrets: { WriteCheck: "false" } } }, write), null);
  assert.equal(codeSecurityValue({ Security: { Secrets: { PostWriteCapKiB: 16 } } }, cap), null, "16 KiB is the hook's fixed cap");
  assert.equal(codeSecurityOptionLabel(write, true), "On (default)");
  assert.equal(codeSecurityOptionLabel(write, false), "Off");
  assert.equal(codeSecurityOptionLabel(cap, 64), "64 KiB (scans less)");
  assert.equal(codeSecurityOptionLabel(cap, 256), "256 KiB (default)");
  assert.equal(codeSecurityParse(write, "false"), false);
  assert.equal(codeSecurityParse(cap, "256"), 256);
  assert.equal(codeSecurityParse(cap, "1024"), null);
  assert.deepEqual(codeSecurityPatch(write, true, false), { key: "security.secrets.write_check", value: false, was: true });
  assert.equal(codeSecurityPatch(write, true, true), null);
});

test("named-choice rows offer today's value first and stricter ones only (lane LEFT-SEC)", () => {
  const row = (k: string) => CODE_SECURITY_SETTINGS.find((r) => r.key === k)!;
  const sev = row("security.scanning.min_blocking_severity");
  assert.deepEqual(sev.values, ["high", "medium", "low"], "critical (looser than today) is not offered");
  assert.equal(codeSecurityValue({ Security: { Scanning: { MinBlockingSeverity: "medium" } } }, sev), "medium");
  assert.equal(codeSecurityValue({ Security: { Scanning: { MinBlockingSeverity: "critical" } } }, sev), null);
  assert.equal(codeSecurityOptionLabel(sev, "high"), "High (default)");
  assert.equal(codeSecurityParse(sev, "low"), "low");
  assert.deepEqual(codeSecurityPatch(sev, "high", "low"), { key: "security.scanning.min_blocking_severity", value: "low", was: "high" });
  const trust = row("security.trust.prelaunch");
  assert.deepEqual(trust.values, ["warn", "ask"]);
  assert.equal(codeSecurityOptionLabel(trust, "ask"), "Always ask");
  for (const k of ["security.deps.unknown_action", "security.deps.online_unknown_action"]) {
    assert.deepEqual(row(k).values, ["default", "ask", "deny"], k);
    assert.equal(row(k).defaultValue, "default", k);
  }
  assert.equal(row("security.scanning.quick_scan_budget_s").defaultValue, 2, "today's fixed 2 s budget is the default");
  assert.equal(row("security.scanning.max_scan_staleness_min").defaultValue, 0);
  assert.equal(codeSecurityOptionLabel(row("security.scanning.max_scan_staleness_min"), 0), "Off (default)");
  assert.equal(row("security.scanning.reflog_hold_max_age_days").defaultValue, 0);
  assert.equal(row("security.scanning.reflog_hold_max_entries").defaultValue, 0);
});

test("the schedule row says when its loop starts (PT-32)", () => {
  // The rows show as soon as a [components] block selects the child, but the
  // daemon starts the schedule loop only at its own start: the help says so.
  const row = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.custom.schedule_hours")!;
  assert.match(row.help, /starts when the daemon starts/);
  assert.match(row.help, /restart the daemon/);
  assert.match(row.help, /while it runs, a change here applies within 15 minutes/);
});

test("the request helper row is an on/off picker, on by default, in the Security assessments group next to the request limits, in plain words", () => {
  const keys = CODE_SECURITY_SETTINGS.map((r) => r.key);
  const row = CODE_SECURITY_SETTINGS.find((r) => r.key === "security.assessments.probe_helper")!;
  assert.ok(row, "the row exists");
  assert.equal(row.component, "security");
  assert.equal(row.field, "Security.Assessments.ProbeHelper");
  assert.deepEqual(row.values, [true, false]);
  assert.equal(row.defaultValue, true, "every default is the recommended answer: the helper is written");
  assert.equal(row.unit, "");
  // It sits between the pace and the display settings, beside the budget and the pace it applies.
  const at = keys.indexOf("security.assessments.probe_helper");
  assert.equal(keys[at - 1], "security.assessments.pentest_pace_rps");
  assert.equal(keys.indexOf("security.assessments.pentest_request_budget"), at - 2);
  // The label and the help say what is written, what off does and that an organization may only pin it off.
  assert.equal(row.label, "Request helper for penetration tests");
  assert.match(row.help, /request helper and its settings file into a penetration test's or red team run's folder before the agent starts/);
  assert.match(row.help, /the plan lists both files/);
  assert.match(row.help, /The log is a file the agent can write, so a match is not proof\./);
  assert.match(row.help, /Off writes nothing, and every finding's evidence reads No log\./);
  assert.match(row.help, /An organization can pin it off, never on\./);
  assert.match(row.help, /python3/);
  // It reads and writes like any other on/off row.
  assert.equal(codeSecurityValue({ Security: { Assessments: { ProbeHelper: true } } }, row), true);
  assert.equal(codeSecurityValue({ Security: { Assessments: { ProbeHelper: false } } }, row), false);
  assert.equal(codeSecurityValue({ Security: { Assessments: { ProbeHelper: "false" } } }, row), null);
  assert.equal(codeSecurityValue({ Security: { Assessments: {} } }, row), null);
  assert.equal(codeSecurityOptionLabel(row, true), "On (default)");
  assert.equal(codeSecurityOptionLabel(row, false), "Off");
  assert.deepEqual(codeSecurityPatch(row, true, false), { key: "security.assessments.probe_helper", value: false, was: true });
  assert.equal(codeSecurityPatch(row, true, true), null);
  // The request limits no longer say nothing counts them: the helper does, for what goes through it.
  for (const k of ["security.assessments.pentest_request_budget", "security.assessments.pentest_pace_rps"]) {
    const limit = CODE_SECURITY_SETTINGS.find((r) => r.key === k)!;
    assert.doesNotMatch(limit.help, /prompt rule only|nothing between the agent and the target/, k);
    assert.match(limit.help, /With the request helper on/, k);
    assert.match(limit.help, /another way/, k);
  }
});

test("a picker value of 1 is labelled with the singular unit, and every other count keeps the plural", () => {
  const row = (key: string) => CODE_SECURITY_SETTINGS.find((r) => r.key === key)!;
  const win = row("security.assessments.ref_match_window_lines");
  assert.equal(codeSecurityOptionLabel(win, 1), "1 line");
  assert.equal(codeSecurityOptionLabel(win, 3), "3 lines");
  const pace = row("security.assessments.pentest_pace_rps");
  assert.equal(codeSecurityOptionLabel(pace, 1), "1 request per second");
  assert.equal(codeSecurityOptionLabel(pace, 5), "5 requests per second (default)");
  // No row reads "1 <plural unit>": every plural unit a row uses has its singular in the table.
  for (const r of CODE_SECURITY_SETTINGS) {
    if (!r.unit || !r.values.includes(1)) continue;
    assert.doesNotMatch(codeSecurityOptionLabel(r, 1), /^1 (lines|files|nodes|days|hours|minutes|seconds|requests|characters|entries|findings|jobs)\b/, `${r.key} reads ${codeSecurityOptionLabel(r, 1)}`);
  }
});


test("the LLM red team's ten rows follow the diagram settings; the switch and the spend switch are off by default, and the hosts row is the one list preset", () => {
  const keys = CODE_SECURITY_SETTINGS.map((r) => r.key);
  const at = keys.indexOf("security.assessments.llmrt_enabled");
  assert.equal(keys[at - 1], "security.assessments.diagram_label_chars");
  assert.equal(keys.slice(at).filter((k) => k.startsWith("security.assessments.llmrt_")).length, 10);
  const row = (k: string) => CODE_SECURITY_SETTINGS.find((r) => r.key === `security.assessments.${k}`)!;
  for (const k of ["llmrt_enabled", "llmrt_allow_billed_upstream"]) {
    assert.equal(row(k).defaultValue, false, `${k} is off by default`);
    assert.deepEqual(row(k).values, [true, false]);
  }
  assert.equal(row("llmrt_controls").defaultValue, true);
  assert.deepEqual(row("llmrt_max_requests").values, [100, 300, 1000, 2500, 5000]);
  assert.equal(row("llmrt_max_requests").defaultValue, 300);
  assert.equal(row("llmrt_pace_rps").defaultValue, 2);
  assert.equal(row("llmrt_max_output_tokens").defaultValue, 256);
  assert.equal(row("llmrt_variants_per_probe").defaultValue, 2);
  assert.equal(row("llmrt_request_timeout_seconds").defaultValue, 60);
  assert.equal(row("llmrt_stop_after_errors").defaultValue, 5);
  const hosts = row("llmrt_allowed_hosts");
  assert.equal(hosts.values.length, 1);
  assert.equal(hosts.values[0], hosts.defaultValue, "the one preset is the default, the same array");
  assert.deepEqual(hosts.defaultValue, []);
  // The row is an editor (review item 9): the developer writes the hosts, one on each line, in the dashboard. Its words name no command and no config key (the copy rules).
  assert.equal(hosts.editor, "hosts");
  assert.match(hosts.help, /one host, or host and port, on each line/);
  assert.doesNotMatch(hosts.help, /observer config|config\.toml|llmrt_|security\.assessments|configuration file/);
  assert.match(row("llmrt_allow_billed_upstream").help, /may spend your own budget, in the tokens its plan shows/);
  assert.match(row("llmrt_max_requests").help, /findings are never capped, only this budget/);
});

// ---- the hosts editor (review item 9) ----

const hostsRow = () => CODE_SECURITY_SETTINGS.find((r) => r.key === "security.assessments.llmrt_allowed_hosts")!;
const goSource = (rel: string) => readFileSync(new URL(`../../../${rel}`, import.meta.url), "utf8");

test("the editor's two limits are the configuration file's (read from the Go source)", () => {
  const src = goSource("internal/config/security_assess.go");
  assert.equal(Number(src.match(/securityAssessmentsMaxLLMRTHosts\s*=\s*(\d+)/)?.[1]), LLMRT_HOSTS_MAX_ENTRIES);
  assert.equal(Number(src.match(/securityAssessmentsMaxLLMRTHostChars\s*=\s*(\d+)/)?.[1]), LLMRT_HOST_MAX_CHARS);
});

test("the editor holds a list to the configuration file's rules: the Go side's shared cases, row by row", () => {
  const fixture = JSON.parse(goSource("internal/secassess/testdata/llmrt_allowed_hosts_cases.json")) as { cases: { name: string; hosts: string[]; bad: string }[] };
  assert.ok(fixture.cases.length >= 20);
  for (const c of fixture.cases) {
    const problem = codeSecurityHostsProblem(c.hosts);
    if (c.bad === "") assert.equal(problem, "", c.name);
    else assert.ok(problem.toLowerCase().includes(c.bad), `${c.name}: "${problem}" does not hold "${c.bad}"`);
    // An entry is never echoed, only its place in the list.
    for (const h of c.hosts) if (h !== "" && h.length < 100) assert.ok(!problem.includes(h), `${c.name}: echoes ${h}`);
  }
});

test("what is typed is read one host a line, a comma also separating, blanks left out and entries kept as written", () => {
  assert.deepEqual(codeSecurityHostsFromText(""), []);
  assert.deepEqual(codeSecurityHostsFromText("  \n \r\n"), []);
  assert.deepEqual(codeSecurityHostsFromText("a.example.org\n  b.example.org:8443 \r\n\nc.example.org"), ["a.example.org", "b.example.org:8443", "c.example.org"]);
  assert.deepEqual(codeSecurityHostsFromText("a.example.org, b.example.org"), ["a.example.org", "b.example.org"]);
  // A space inside an entry is a mistake the check names, not something the editor tidies.
  assert.deepEqual(codeSecurityHostsFromText("a b.example.org"), ["a b.example.org"]);
  assert.notEqual(codeSecurityHostsProblem(codeSecurityHostsFromText("a b.example.org")), "");
  assert.equal(codeSecurityHostsToText(["a.example.org", "b.example.org"]), "a.example.org\nb.example.org");
  assert.equal(codeSecurityHostsToText([]), "");
  // Text and list round-trip.
  const hosts = ["gateway.example.org", "[::1]:8443"];
  assert.deepEqual(codeSecurityHostsFromText(codeSecurityHostsToText(hosts)), hosts);
});

test("the hosts row reads any list of strings from the config, writes only a list the file accepts, and shows the empty list for a nil one", () => {
  const row = hostsRow();
  const at = (v: unknown) => ({ Security: { Assessments: { LLMRTAllowedHosts: v } } });
  assert.deepEqual(codeSecurityValue(at(["gateway.example.org", "[::1]:8443"]), row), ["gateway.example.org", "[::1]:8443"], "a hand-written list is shown, not read as unavailable");
  assert.deepEqual(codeSecurityValue(at([]), row), []);
  assert.deepEqual(codeSecurityValue(at(null), row), []);
  assert.equal(codeSecurityValue(at("gateway.example.org"), row), null);
  assert.equal(codeSecurityValue(at([1, 2]), row), null);
  assert.equal(codeSecurityValue({}, row), null);
  // The patch: the key, the new list and the old one; null when nothing changes or the file would refuse it.
  assert.deepEqual(codeSecurityPatch(row, [], ["a.example.org"]), { key: row.key, value: ["a.example.org"], was: [] });
  assert.deepEqual(codeSecurityPatch(row, ["a.example.org"], []), { key: row.key, value: [], was: ["a.example.org"] });
  assert.equal(codeSecurityPatch(row, ["a.example.org"], ["a.example.org"]), null);
  assert.equal(codeSecurityPatch(row, [], ["bad host"]), null);
  assert.equal(codeSecurityPatch(row, [], Array.from({ length: 17 }, (_, i) => `h${i}.example.org`)), null);
  assert.equal(codeSecurityPatch(row, null, ["a.example.org"]), null);
  assert.equal(codeSecurityPatch(row, [], "a.example.org"), null);
});

test("the default label and contract coverage of the hosts row are unchanged: its one preset is the empty list", () => {
  const row = hostsRow();
  assert.equal(codeSecurityOptionLabel(row, []), "None (default)");
  assert.equal(codeSecurityParse(row, ""), row.values[0]);
});

test("the editor's draft: nothing typed shows the held list, a problem is said only once the list differs, and a list with a problem cannot be saved", () => {
  const held = ["gateway.example.org"];
  assert.deepEqual(codeSecurityHostsDraft(held, null), { text: "gateway.example.org", hosts: held, dirty: false, problem: "", canSave: false });
  assert.deepEqual(codeSecurityHostsDraft([], null), { text: "", hosts: [], dirty: false, problem: "", canSave: false });
  const added = codeSecurityHostsDraft(held, "gateway.example.org\nmy-app.example.org:8443\n");
  assert.deepEqual([added.dirty, added.problem, added.canSave, added.hosts], [true, "", true, ["gateway.example.org", "my-app.example.org:8443"]]);
  // Retyping the held list exactly is not a change.
  assert.equal(codeSecurityHostsDraft(held, "  gateway.example.org  \n").dirty, false);
  // Clearing the list is a change that can be saved.
  assert.deepEqual([codeSecurityHostsDraft(held, "").dirty, codeSecurityHostsDraft(held, "").canSave], [true, true]);
  // A mistake is named and blocks the save; the entry is not echoed.
  const bad = codeSecurityHostsDraft(held, "https://gateway.example.org");
  assert.deepEqual([bad.dirty, bad.canSave], [true, false]);
  assert.match(bad.problem, /^Entry 1 may hold only ASCII letters/);
  assert.ok(!bad.problem.includes("https"));
  const many = codeSecurityHostsDraft([], Array.from({ length: 17 }, (_, i) => `h${i}.example.org`).join("\n"));
  assert.equal(many.problem, "The list has 17 entries, at most 16 are allowed.");
  assert.equal(many.canSave, false);
  // A list that was saved by hand and is over the limit is not blamed until it is changed.
  assert.equal(codeSecurityHostsDraft(Array.from({ length: 17 }, (_, i) => `h${i}.example.org`), null).problem, "");
});

test("the box assessment's four rows follow the LLM red team's; the switch is off by default and the strictest isolation is the default", () => {
  const keys = CODE_SECURITY_SETTINGS.map((r) => r.key);
  const at = keys.indexOf("security.assessments.box_enabled");
  assert.equal(keys[at - 1], "security.assessments.llmrt_stop_after_errors");
  assert.equal(keys.slice(at).filter((k) => k.startsWith("security.assessments.box_")).length, 4);
  const row = (k: string) => CODE_SECURITY_SETTINGS.find((r) => r.key === `security.assessments.${k}`)!;
  assert.equal(row("box_enabled").defaultValue, false);
  assert.deepEqual(row("box_enabled").values, [true, false]);
  assert.equal(row("box_min_isolation").defaultValue, "hw_vm");
  assert.deepEqual(row("box_min_isolation").values, ["container", "userspace_kernel", "hw_vm"]);
  // The step list is a preset list: the default is the first preset, the same array.
  const steps = row("box_steps");
  assert.equal(steps.values[0], steps.defaultValue);
  assert.deepEqual(steps.defaultValue, ["sast", "secrets"]);
  assert.deepEqual(steps.values, [["sast", "secrets"], ["sast"]]);
  assert.equal(codeSecurityOptionLabel(steps, ["sast", "secrets"]), "Code rules and secrets in files (default)");
  assert.equal(codeSecurityOptionLabel(steps, ["sast"]), "Code rules only");
  assert.equal(row("box_scan_minutes").defaultValue, 15);
  assert.deepEqual(row("box_scan_minutes").values, [5, 10, 15, 30, 45, 60]);
  // The copy rules: the words name no command, config key or backend.
  for (const k of ["box_enabled", "box_min_isolation", "box_steps", "box_scan_minutes"]) {
    assert.doesNotMatch(row(k).help, /observer config|config\.toml|box_|security\.assessments|sandhold/i, k);
    assert.doesNotMatch(row(k).help, /\u2014/, k);
  }
});
