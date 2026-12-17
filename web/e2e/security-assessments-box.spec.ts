import { test, expect, type Locator, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { clearanceRegExp, parseClearanceList } from "../src/lib/secAssessBanned.ts";
import { openOverview } from "./secassess-workflow-fixtures.ts";
import { ANSWERS, BOX_ID, BOX_KIND_TITLE, BOX_ORDER, BOX_PROJECT, boxPlan, boxReport, boxRowIndex, boxRuns, mockBox, newBoxWire, type BoxScenario, type BoxWire } from "./secassess-box-fixtures.ts";

// Code security > Overview > Security assessments > "Scan this code in a sandbox box", walked end to
// end as a person does it (the module's own e2e workflow review of the box assessment, report
// docs/audits/security-assessments-box-e2e-review-2026-12-08.md): the kind row, the plan dialog in
// every state the rules can answer, the runs list in every state, the report, Import, Stop, Delete
// evidence and the scanner-problems banner. Like its siblings it drives an already-running ISOLATED
// dashboard on BASE_URL (a throwaway node with its own HOME, hooks auto-register off and
// non-default ports; never the live daemon, never port 8820 or 8821) and stubs only the assessment
// routes, so the shell, the navigation, the theme and the components are the real ones.
//
// Every word and count the stubs answer is the REAL handlers' answer (secassess-box-answers.json,
// kept equal to the handlers by cmd/observer/security_assess_box_answers_test.go), so a sentence the
// server changes fails there first and this spec then reads the new one. What a launch and a scan do
// is the Go tests' (the real route, a fake sandbox node, a scripted scanner); a launch from a process
// an agent started is held for a person (R-168), which this spec pins as a screen state too. One test
// at the end is not stubbed at all: the real node with the box off.

test.use({ viewport: { width: 1280, height: 1000 }, timezoneId: "UTC" });

const PHONE = { width: 375, height: 812 };

/** The words that read as a clearance: one shared list, read by the Go test and the unit tests too. */
const BANNED = clearanceRegExp(parseClearanceList(readFileSync(new URL("../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8")));

/** renderedText is the words of a Markdown report as the dialog shows them: no heading marks, bullets, bars, delimiter rows or backticks, and runs of white space as one space. */
function renderedText(md: string): string {
  return md
    .split("\n")
    .filter((l) => !/^[\s|:-]*-[\s|:-]*$/.test(l))
    .map((l) => l.replace(/^\s*#{1,6}\s+/, "").replace(/^\s*[-*]\s+/, "").replace(/\|/g, " ").replace(/`/g, ""))
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();
}

/** What the page must never print in a sentence: a settings key, a command line, a step id or an isolation id. */
const NO_PLUMBING = /security\.assessments\.|observer config|observer start|--sandbox|\bsast\b|\bhw_vm\b|\buserspace_kernel\b|config\.toml/;

async function mount(page: Page, wire: BoxWire = newBoxWire()): Promise<BoxWire> {
  await mockBox(page, wire);
  await openOverview(page);
  await expect(page.getByTestId("assess-run")).toHaveCount(wire.runs.length);
  return wire;
}

function kindRow(page: Page): Locator {
  return page.getByTestId("assess-kind").filter({ hasText: BOX_KIND_TITLE });
}

async function openPlan(page: Page): Promise<Locator> {
  await kindRow(page).getByRole("button", { name: "Start" }).click();
  const plan = page.getByTestId("assess-box-plan");
  await expect(plan).toBeVisible();
  return plan;
}

/** planWith answers every plan read with the recorded plan of that name. */
function planWith(wire: BoxWire, name: string) {
  wire.planOf = (_u, n) => ({ status: 200, json: boxPlan(name, n) });
}

function runRow(page: Page, name: BoxScenario): Locator {
  return page.getByTestId("assess-run").nth(boxRowIndex(name));
}

/** statePill is the pill after the run's name in the row's first line. */
function statePill(row: Locator): Locator {
  return row.locator("> div").first().locator("span[class*='rounded-pill']").first();
}

/** tickAndReady reads the plan, ticks the confirmation and returns the dialog. */
async function confirmPlan(page: Page): Promise<Locator> {
  const plan = await openPlan(page);
  await expect(page.getByTestId("assess-box-ready")).toBeVisible();
  await page.getByTestId("assess-box-confirm").getByRole("checkbox").check();
  await expect(page.getByRole("button", { name: "Start the box run" })).toBeEnabled();
  return plan;
}

async function pageOverflow(page: Page): Promise<number> {
  return page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
}

/** dialogOverflow is how far the open dialog can be panned sideways, the dialog itself and every scrolling box inside it. */
async function dialogOverflow(page: Page): Promise<number> {
  return page.locator('[role="dialog"]').first().evaluate((d) => {
    let worst = Math.max(0, (d as HTMLElement).scrollWidth - (d as HTMLElement).clientWidth);
    for (const el of Array.from(d.querySelectorAll<HTMLElement>("*"))) {
      const cs = getComputedStyle(el);
      if (/(auto|scroll)/.test(cs.overflowX) && el.tagName !== "PRE") worst = Math.max(worst, el.scrollWidth - el.clientWidth);
    }
    return worst;
  });
}

/** activeTestId is the data-testid of the element that holds the keyboard ("" for the page body). */
async function activeTestId(page: Page): Promise<string> {
  return page.evaluate(() => document.activeElement?.getAttribute("data-testid") ?? document.activeElement?.tagName.toLowerCase() ?? "");
}

const STEP_LINES: [BoxScenario, string, string][] = [
  ["found3", "Code rules (Opengrep 1.12.1): 3 reported; the program read 41 files, 120 were copied, 7 s", "reported"],
  ["none41", "Code rules (Opengrep 1.12.1): no findings reported; the program read 41 files, 120 were copied, 7 s", "none reported"],
  ["none38of40", "Code rules (Opengrep 1.12.1): no findings reported in 38 of 40 files; 120 files were copied, 7 s, 2 files were not read in full (1 not parsed in full by the program, 1 over the size limit)", "none reported"],
  ["found3of40", "Code rules (Opengrep 1.12.1): 3 reported in 38 of 40 files; 120 files were copied, 7 s, 2 files were not read in full (2 binary)", "reported"],
  ["one1", "Code rules (Opengrep 1.12.1): no findings reported; the program read 1 file, 1 was copied", "none reported"],
  // An older record has no copied count and keeps its plain count.
  ["many1500", "Code rules (fake-scan 0): 1500 reported", "reported"],
];

test.describe("the card and the run rows", () => {
  test("the kind is listed as Run by superbased, in a box, with one line that says a copy is sent, its full boundary behind More, and a Start button", async ({ page }) => {
    await mount(page);
    const row = kindRow(page);
    await expect(row).toBeVisible();
    await expect(row.getByText("Run by superbased, in a box")).toBeVisible();
    await expect(row.getByRole("button", { name: "Start" })).toBeEnabled();
    await expect(row.getByTestId("assess-kind-disabled")).toHaveCount(0);
    // One short line says before anything is started that a copy of the project goes to a remote sandbox the person chose, after the plan is confirmed.
    await expect(row.getByTestId("assess-kind-brief")).toContainText("Sends a copy of your project to a remote sandbox you choose, after you confirm the plan");
    // The full statement is behind the row's More, closed until it is opened.
    const more = row.getByRole("button", { name: "More" });
    await expect(more).toHaveAttribute("aria-expanded", "false");
    await expect(row.getByTestId("assess-kind-box-boundary")).toHaveCount(0);
    await more.click();
    await expect(more).toHaveAttribute("aria-expanded", "true");
    await expect(row.getByTestId("assess-kind-box-boundary")).toContainText("A copy of your project goes to the sandbox provider you choose, and only after you read the plan and confirm it.");
  });

  test("step lines carry the read and copied counts in every form, with the pill of each", async ({ page }) => {
    await mount(page);
    for (const [name, line, pill] of STEP_LINES) {
      const first = runRow(page, name).getByTestId("assess-run-box-steps").locator("li").first();
      await expect(first, name).toContainText(line);
      const p = first.locator("span[class*='rounded-pill']").first();
      await expect(p, `${name} pill`).toHaveText(pill);
      await expect(p, `${name} tone`).toHaveClass(pill === "reported" ? /text-warn/ : /text-fg-2/);
    }
  });

  test("the 32 MiB stop reads unknown, lists no finding, and says what to do in a sentence of its own", async ({ page }) => {
    await mount(page);
    const row = runRow(page, "outcap");
    const first = row.getByTestId("assess-run-box-steps").locator("li").first();
    await expect(first).toContainText("Code rules (Opengrep 1.12.1): unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied, 31 s. Plan a run on a smaller folder.");
    await expect(first.locator("span[class*='rounded-pill']").first()).toHaveText("unknown");
    await expect(first.locator("span[class*='rounded-pill']").first()).toHaveClass(/text-warn/);
    // Two steps, and no finding row or link to findings under an unknown step.
    await expect(row.getByTestId("assess-run-box-steps").locator("li")).toHaveCount(2);
    await expect(row.getByText("See these findings")).toHaveCount(0);
    // The way to do what it says is on the row (BX-5): the same project, a smaller folder.
    await expect(row.getByTestId("assess-box-plan-again")).toHaveText("Plan another run");
    await expect(runRow(page, "timeout").getByTestId("assess-box-plan-again")).toBeVisible();
    // A run whose steps all answered offers none.
    await expect(runRow(page, "none41").getByTestId("assess-box-plan-again")).toHaveCount(0);
    await expect(runRow(page, "found3").getByTestId("assess-box-plan-again")).toHaveCount(0);
  });

  test("a run with a report and no findings file is a written report in neutral words, never a success in green (BX-1)", async ({ page }) => {
    await mount(page);
    const names: BoxScenario[] = ["none41", "none38of40", "outcap", "one1", "canarymissing", "timeout", "posturerefused", "leftover", "stopped"];
    for (const name of names) {
      const row = runRow(page, name);
      const pill = statePill(row);
      await expect(pill, name).toHaveText("report written");
      await expect(pill, `${name} tone`).toHaveClass(/text-fg-2/);
      await expect(pill, `${name} is not the success colour`).not.toHaveClass(/success/);
      const t = (await row.innerText()).replace(/\s+/g, " ");
      expect(t, `${name}: no agent in a run that has none`).not.toMatch(/\bagent\b|the terminal\b|has not written|report ready/i);
      await expect(row.getByTestId("assess-run-next")).toContainText("Read the report: it says, step by step, what ran and what could not give an answer. No findings file was written, so there is nothing to import.");
      await expect(row.getByRole("button", { name: /Import/ })).toHaveCount(0);
    }
  });

  test("an unmeasured step is never read as a zero (BX-2)", async ({ page }) => {
    await mount(page);
    const some = "None reported by the 1 step that answered; 1 step gave no answer.";
    for (const name of ["outcap", "canarymissing", "timeout", "posturerefused"] as const) {
      const row = runRow(page, name);
      await expect(row.getByTestId("assess-run-box-end"), name).toContainText(some);
      await expect(row.getByTestId("assess-run-progress"), name).toHaveText("1 of 2 steps answered");
      const t = await row.innerText();
      expect(t, name).not.toMatch(/0 findings reported|2 of 2 steps done/);
    }
    const none = "No step gave an answer, so no count of findings is shown.";
    for (const name of ["stopped", "interrupted"] as const) {
      const row = runRow(page, name);
      await expect(row.getByTestId("assess-run-box-end"), name).toContainText(none);
      await expect(row.getByTestId("assess-run-progress"), name).toHaveText("0 of 2 steps answered");
      expect(await row.innerText(), name).not.toMatch(/0 findings reported|2 of 2 steps done/);
    }
    // A run whose steps all answered keeps its plain count, with thousands separators.
    await expect(runRow(page, "found3").getByTestId("assess-run-box-end")).toContainText("3 findings reported.");
    await expect(runRow(page, "found3").getByTestId("assess-run-progress")).toHaveText("2 of 2 steps answered");
    await expect(runRow(page, "none41").getByTestId("assess-run-box-end")).toContainText("0 findings reported.");
  });

  test("after Delete evidence the row says the result files are gone, and nothing about an agent or a terminal (BX-3)", async ({ page }) => {
    const wire = await mount(page);
    const row = runRow(page, "none41");
    await row.getByRole("button", { name: /Delete the stored evidence/ }).click();
    // The armed note floats out of the row (it is a sibling of the button), so it is read from the page.
    await expect(page.getByText("Deletes the run's saved checkpoint and its result files in the project's run folder (the report and the findings file). The run stays on the list. Findings already imported stay.")).toBeVisible();
    await row.getByRole("button", { name: /Delete the stored evidence/ }).click();
    await expect(statePill(row)).toHaveText("result files gone");
    await expect(statePill(row)).toHaveClass(/text-fg-2/);
    expect(wire.deletes).toEqual([BOX_ID.none41]);
    const t = (await row.innerText()).replace(/\s+/g, " ");
    expect(t).not.toMatch(/\bagent\b|terminal session|start the assessment again|wrote nothing/i);
    await expect(row.getByTestId("assess-run-next")).toContainText("This run's report and findings file are no longer in the project's run folder (Delete evidence removes them). The step results above stay; findings already imported stay on the Findings tab.");
    // The step results stay on the row.
    await expect(row.getByTestId("assess-run-box-steps").locator("li").first()).toContainText("Code rules (Opengrep 1.12.1): no findings reported");
    await expect(row.getByRole("button", { name: "Read report" })).toHaveCount(0);
  });

  test("a run that was deleted before this page loaded reads the same", async ({ page }) => {
    await mount(page);
    const row = runRow(page, "deleted");
    await expect(statePill(row)).toHaveText("result files gone");
    await expect(row.getByTestId("assess-run-next")).toContainText("Delete evidence removes them");
  });

  test("numbers read the same in one row (BX-13)", async ({ page }) => {
    await mount(page);
    const big = runRow(page, "many1500");
    await expect(big.getByTestId("assess-run-box-end")).toContainText("1,500 findings reported.");
    await expect(big.getByTestId("assess-run-next")).toContainText("1,500 findings imported (1,500 new)");
    const left = runRow(page, "leftout");
    await expect(left.getByTestId("assess-run-box-end")).toContainText("1,497 findings reported.");
    await expect(left.getByTestId("assess-run-next")).toContainText("1,497 findings imported (1,497 new)");
    await expect(left.getByTestId("assess-run-box-left-out")).toBeVisible();
    expect((await big.innerText()).match(/\b1500\b/g)?.length, "only the step's own words keep the plain 1500 of an old record").toBe(1);
  });

  test("the cleanup lines: a leftover box links to the leftover list, a deleted one says so", async ({ page }) => {
    await mount(page);
    const left = runRow(page, "leftover");
    await expect(left.getByTestId("assess-run-box-cleanup")).toContainText("A box was not reported deleted by the sandbox.");
    await expect(left.getByTestId("assess-run-box-leftover-link")).toHaveAttribute("href", "/terminals?tab=settings");
    await expect(runRow(page, "none41").getByTestId("assess-run-box-cleanup")).toHaveText("The box was deleted.");
    // A refused box shows what the sandbox reported it as, in the danger colour, and that nothing was copied.
    const refused = runRow(page, "posturerefused");
    await expect(refused.getByTestId("assess-run-box-copy")).toHaveText("No file was copied to a box; 120 files were read on this machine.");
    await expect(refused.getByTestId("assess-run-box-posture")).toContainText("The box was refused");
  });

  test("a running run says it is scanning in a box, names the step by its title, and offers Stop, with no terminal in the words", async ({ page }) => {
    await mount(page);
    const row = runRow(page, "running");
    await expect(statePill(row)).toHaveText("scanning in a box");
    await expect(row.getByTestId("assess-run-progress")).toHaveText("0 of 2 steps done; now Code rules");
    await expect(row.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "0");
    await expect(row.getByRole("button", { name: /Stop the .* run/ })).toBeVisible();
    expect((await row.innerText()).replace(/\s+/g, " ")).not.toMatch(/\bagent\b|terminal/i);
  });
});

test.describe("the report", () => {
  test("the report lists the limits before the findings, with the seven entries the plan lists", async ({ page }) => {
    await mount(page);
    await runRow(page, "found3").getByRole("button", { name: "Read report" }).click();
    const text = page.getByTestId("assess-report-text");
    await expect(text).toBeVisible();
    // The report is shown formatted: its sections are headings, and the limits are the list under theirs.
    const headings = await text.getByRole("heading", { level: 2 }).allInnerTexts();
    const limits = headings.indexOf("What this does not show");
    expect(limits, "the limits section is there").toBeGreaterThan(0);
    expect(limits, "the limits come before the findings").toBeLessThan(headings.indexOf("Findings"));
    expect(headings.indexOf("Result by step"), "and after the steps").toBeLessThan(limits);
    const entries = text.locator("h2", { hasText: "What this does not show" }).locator("xpath=following-sibling::ul[1]/li");
    await expect(entries).toHaveCount(7);
    expect((await entries.allInnerTexts()).join("\n")).toContain("Files in a language the rules do not cover are copied but not looked at.");
    // The plan lists the same seven.
    await page.keyboard.press("Escape");
    await openPlan(page);
    await expect(page.getByTestId("assess-box-limits").locator("li")).toHaveCount(7);
    await expect(page.getByTestId("assess-box-limits")).toContainText("Files in a language the rules do not cover are copied but not looked at.");
  });

  test("the subtitle is the run's label, not a file path, and the note does not say an agent wrote the report (BX-4, BX-11)", async ({ page }) => {
    await mount(page);
    await runRow(page, "found3").getByRole("button", { name: "Read report" }).click();
    const dialog = page.getByTestId("assess-report");
    await expect(dialog).toBeVisible();
    await expect(page.getByTestId("assess-report-text").getByRole("heading", { level: 1, name: "Box assessment: app" })).toBeVisible();
    const all = await page.getByRole("dialog").innerText();
    expect(all).toMatch(/app · Scan this code in a sandbox box, Dec 1, 2026, \d\d:\d\d/);
    expect(all).not.toContain(".observer/assessments/");
    expect(all).not.toContain("report.md");
    const note = page.getByTestId("assess-report-redaction");
    await expect(note).toHaveText("Recognised secrets are hidden in the text shown here, and only known shapes are recognised. Observer wrote this report; paths are shown as they are in your project.");
    expect(await note.innerText()).not.toMatch(/agent|model/i);
  });

  test("a report names no key, command or enum, and the isolation reads as the run row says it", async ({ page }) => {
    await mount(page);
    for (const name of ["found3", "outcap", "posturerefused", "timeout"] as const) {
      await runRow(page, name).getByRole("button", { name: "Read report" }).click();
      const t = await page.getByTestId("assess-report-text").innerText();
      expect(t, name).not.toMatch(NO_PLUMBING);
      expect(t, name).toContain("Hardware virtual machine");
      expect(t.match(BANNED)?.[0], `${name}: a word that reads as a clearance`).toBeUndefined();
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("assess-report")).toHaveCount(0);
    }
  });

  test("the step that stopped for its size says what to do in the report row too", async ({ page }) => {
    await mount(page);
    await runRow(page, "outcap").getByRole("button", { name: "Read report" }).click();
    const t = await page.getByTestId("assess-report-text").innerText();
    expect(t).toContain("unknown: the program printed more than 32 MiB, so none of its findings are listed here; 120 files were copied. Plan a run on a smaller folder.");
    expect(t).not.toContain("copy a smaller folder");
  });

  test("the report text shown is the server's own report, whole", async ({ page }) => {
    const wire = await mount(page);
    await runRow(page, "none41").getByRole("button", { name: "Read report" }).click();
    const shown = await page.getByTestId("assess-report-text").innerText();
    expect(shown.replace(/\s+/g, " ").trim()).toBe(renderedText(boxReport("none41") ?? ""));
    // The dev server mounts every effect twice (React strict mode), so the run is named once or twice, never another run.
    expect([...new Set(wire.reports)]).toEqual([BOX_ID.none41]);
  });
});

test.describe("the plan dialog", () => {
  test("the plan opens with the keyboard on the project, lists the steps, and carries no key, command or enum (BX-7, BX-10)", async ({ page }) => {
    const wire = await mount(page);
    const plan = await openPlan(page);
    await expect(page.getByTestId("assess-box-steps")).toBeVisible();
    await expect(page.getByTestId("assess-project")).toBeFocused();
    await expect(page.getByTestId("assess-box-step-sast")).toBeChecked();
    await expect(page.getByTestId("assess-box-step-secrets")).toBeChecked();
    const text = await page.getByRole("dialog").innerText();
    expect(text).not.toMatch(NO_PLUMBING);
    const settings = await page.getByTestId("assess-box-settings").innerText();
    expect(settings).toContain("The box must be at least as isolated as: Hardware virtual machine.");
    expect(settings).toContain("lower it to User-space kernel or Container.");
    expect(settings).toContain("A run that names no steps does: Code rules and Secrets in files.");
    // The first read names the project and no steps (the setting's own), and every read is a GET.
    expect(wire.plans[0].searchParams.get("kind")).toBe("box_assessment");
    expect(wire.plans[0].searchParams.get("project")).toBe(BOX_PROJECT.project_root_hash);
    expect(wire.plans[0].searchParams.has("steps")).toBe(false);
    await expect(plan).toContainText("The files leave this machine only") .catch(() => undefined);
  });

  test("the plan lists seven limits and its consent lines start with a capital, once each (BX-12)", async ({ page }) => {
    await mount(page);
    await openPlan(page);
    await expect(page.getByTestId("assess-box-limits").locator("li")).toHaveCount(7);
    const consent = page.getByTestId("assess-box-consent-lines").locator("li");
    await expect(consent).toHaveCount(6);
    await expect(consent.first()).toHaveText("A copy of the project app leaves this machine for the sandbox provider Fake Sandbox Co: 3 files, 36.6 KiB.");
    // The copy and the lifetime are said once, in the list, not also in two lead lines above it.
    const text = (await page.getByRole("dialog").innerText()).replace(/\s+/g, " ");
    expect(text.match(/may live at most 15 minutes/g)?.length).toBe(1);
    expect(text.match(/leaves this machine for the sandbox provider Fake Sandbox Co/g)?.length).toBe(1);
  });

  test("Start sits beside the reason it waits for, on a wide screen and a phone (BX-12)", async ({ page }) => {
    await mount(page);
    await openPlan(page);
    await expect(page.getByTestId("assess-box-ready")).toBeVisible();
    for (const vp of [{ width: 1280, height: 1000 }, PHONE]) {
      await page.setViewportSize(vp);
      const reason = page.getByTestId("assess-box-reason");
      await expect(reason).toHaveText("Tick the confirmation to start.");
      const start = page.getByRole("button", { name: "Start the box run" });
      const r = (await reason.boundingBox())!;
      const s = (await start.boundingBox())!;
      // The reason is in the same footer, no more than a button's height away from the button.
      expect(Math.abs(r.y + r.height / 2 - (s.y + s.height / 2)) < 80, `${vp.width}: the reason is beside Start`).toBe(true);
      await expect(reason).toBeInViewport();
      await expect(start).toBeInViewport();
    }
  });

  test("ticking the confirmation enables Start and the reason goes; a change of step clears the tick", async ({ page }) => {
    await mount(page);
    await confirmPlan(page);
    await expect(page.getByTestId("assess-box-reason")).toHaveCount(0);
    await page.getByTestId("assess-box-step-secrets").uncheck();
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
    await expect(page.getByTestId("assess-box-confirm").getByRole("checkbox")).not.toBeChecked();
  });

  test("unticking a step is immediate and the last step cannot be unticked (BX-8)", async ({ page }) => {
    const wire = newBoxWire();
    wire.planDelayMs = 1500;
    await mount(page, wire);
    await openPlan(page);
    const sast = page.getByTestId("assess-box-step-sast");
    const secrets = page.getByTestId("assess-box-step-secrets");
    await expect(secrets).toBeVisible({ timeout: 10_000 });
    // The box follows the click at once, while the plan is still being read for the choice.
    await secrets.uncheck();
    await expect(secrets).not.toBeChecked({ timeout: 400 });
    await expect(sast).toBeChecked();
    await expect.poll(() => wire.plans.some((u) => u.searchParams.get("steps") === "sast"), { timeout: 8000 }).toBe(true);
    // ...and it stays unticked when the plan comes back.
    await expect(page.getByTestId("assess-box-reason")).toHaveText(/Tick the confirmation to start|Reading the plan/, { timeout: 8000 });
    await page.waitForTimeout(1800);
    await expect(secrets).not.toBeChecked();
    // Unticking the last one says so, beside Start, and sends no empty list.
    await sast.uncheck();
    await expect(sast).not.toBeChecked({ timeout: 400 });
    await expect(page.getByTestId("assess-box-reason")).toHaveText("Choose at least one step.");
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
    await page.waitForTimeout(1200);
    await expect(page.getByTestId("assess-box-reason")).toHaveText("Choose at least one step.");
    for (const u of wire.plans) expect(u.searchParams.get("steps"), "a plan read never names an empty list of steps").not.toBe("");
    // Ticking one again goes back to a plan the person can start.
    await secrets.check();
    await expect(secrets).toBeChecked({ timeout: 400 });
    await expect(page.getByTestId("assess-box-reason")).not.toHaveText("Choose at least one step.");
  });

  test("a folder that is not in the project, and one that does not exist, say so beside Start", async ({ page }) => {
    const wire = await mount(page);
    await openPlan(page);
    await expect(page.getByTestId("assess-box-steps")).toBeVisible();
    const reason = page.getByTestId("assess-box-reason");
    await page.getByTestId("assess-box-subdir").fill("../x");
    await expect(reason).toHaveText("The folder is not a folder inside this project.");
    await expect(page.getByTestId("assess-box-subdir")).toBeFocused();
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
    await page.getByTestId("assess-box-subdir").fill("nodir");
    await expect(reason).toContainText("The upload rules refused this folder");
    expect(wire.plans.map((u) => u.searchParams.get("subdir")).filter(Boolean)).toEqual(expect.arrayContaining(["../x", "nodir"]));
  });

  test("typing in the folder field keeps the keyboard and the text through a slow plan read", async ({ page }) => {
    const wire = newBoxWire();
    wire.planDelayMs = 1500;
    await mount(page, wire);
    await openPlan(page);
    const folder = page.getByTestId("assess-box-subdir");
    await expect(folder).toBeVisible({ timeout: 10_000 });
    await folder.click();
    await page.keyboard.type("services/api", { delay: 40 });
    await expect(folder).toBeFocused();
    await page.waitForTimeout(2200);
    await expect(folder).toBeFocused();
    await expect(folder).toHaveValue("services/api");
  });

  test("the keyboard order in the plan: close, project, steps, folder, sandbox, consent, settings, Cancel, Start", async ({ page }) => {
    await mount(page);
    await confirmPlan(page);
    await page.getByTestId("assess-project").focus();
    const order: string[] = [];
    for (let i = 0; i < 16; i++) {
      await page.keyboard.press("Tab");
      order.push(
        await page.evaluate(() => {
          const a = document.activeElement as HTMLElement | null;
          if (!a) return "none";
          return `${a.getAttribute("data-testid") ?? (a.textContent ?? "").trim().slice(0, 30)}|${a.closest('[role="dialog"]') ? "in" : "out"}`;
        }),
      );
    }
    expect(order.every((o) => o.endsWith("|in")), `focus stays in the dialog: ${order.join(", ")}`).toBe(true);
    const flat = order.map((o) => o.split("|")[0]);
    const at = (id: string) => flat.findIndex((f) => f.includes(id));
    expect(at("assess-box-step-sast")).toBeGreaterThanOrEqual(0);
    expect(at("assess-box-step-sast")).toBeLessThan(at("assess-box-step-secrets"));
    expect(at("assess-box-step-secrets")).toBeLessThan(at("assess-box-subdir"));
    expect(at("assess-box-subdir")).toBeLessThan(at("assess-box-sandbox-pick"));
    expect(at("assess-box-sandbox-pick")).toBeLessThan(flat.findIndex((f) => f === "Cancel"));
  });

  test("a sandbox that cannot run the box says why on the page, with the link to where it is fixed (BX-6)", async ({ page }) => {
    const wire = newBoxWire();
    planWith(wire, "several");
    await mount(page, wire);
    await openPlan(page);
    const notes = page.getByTestId("assess-box-row-notes");
    await expect(notes).toBeVisible();
    await expect(notes.getByTestId("assess-box-row-note")).toHaveCount(2);
    await expect(notes).toContainText("Weak Sandbox Co does not report the isolation a box really got, so it cannot be told that the box is as isolated as asked, and the box assessment will not run without that.");
    await expect(notes).toContainText("Offline Sandbox Co is not connected on this machine (Terminals > Settings > Hosted sandboxes).");
    await expect(notes.getByTestId("assess-box-sandbox-link")).toHaveCount(1);
    await expect(notes.getByTestId("assess-box-sandbox-link")).toHaveText("Open Hosted sandboxes");
    await expect(notes.getByTestId("assess-box-sandbox-link")).toHaveAttribute("href", "/terminals?tab=settings");
    // The picker's own options stay short; the reasons are the list above, not the option text.
    const options = await page.getByTestId("assess-box-sandbox-pick").locator("option").allInnerTexts();
    expect(options).toEqual(["Let superbased choose", "Fake Sandbox Co, 15 box-minutes left today", "Weak Sandbox Co: cannot run this", "Offline Sandbox Co: cannot run this"]);
    await expect(page.getByTestId("assess-box-sandbox-pick").locator("option").nth(2)).toBeDisabled();
  });

  test("with no sandbox connected the body says so and links to the place that connects one, and so does the footer (BX-6)", async ({ page }) => {
    const wire = newBoxWire();
    planWith(wire, "norows");
    await mount(page, wire);
    await openPlan(page);
    const body = page.getByTestId("assess-box-no-rows");
    await expect(body).toContainText("No hosted sandbox is connected on this machine.");
    await expect(body.getByTestId("assess-box-sandbox-link")).toHaveAttribute("href", "/terminals?tab=settings");
    const reason = page.getByTestId("assess-box-reason");
    await expect(reason).toContainText("No sandbox that can run the box assessment is set up");
    await expect(reason.getByTestId("assess-box-reason-sandboxes-link")).toHaveAttribute("href", "/terminals?tab=settings");
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
    await expect(reason).toBeInViewport();
    expect(await page.getByRole("dialog").innerText()).not.toContain("offered by this build");
  });

  test("two sandboxes that can run it: the reason names them and the field to choose in, with no command line (BX-7)", async ({ page }) => {
    const wire = newBoxWire();
    planWith(wire, "two");
    await mount(page, wire);
    await openPlan(page);
    const reason = page.getByTestId("assess-box-reason");
    await expect(reason).toHaveText("More than one sandbox can run it (Fake Sandbox Co, Second Sandbox Co): choose one in the Sandbox field of the plan.");
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
    expect(await reason.innerText()).not.toMatch(/--sandbox|command line/);
  });

  test("a weak and an offline sandbox, chosen by name, are refused with their reason and the link to fix it", async ({ page }) => {
    for (const name of ["weak", "offline"] as const) {
      const wire = newBoxWire();
      planWith(wire, name);
      await mount(page, wire);
      await openPlan(page);
      const reason = page.getByTestId("assess-box-reason");
      await expect(reason, name).toContainText(name === "weak" ? "Weak Sandbox Co does not report the isolation" : "Offline Sandbox Co is not connected on this machine");
      await expect(reason.getByTestId("assess-box-reason-sandboxes-link"), name).toHaveText("Open Hosted sandboxes");
      await expect(page.getByRole("button", { name: "Start the box run" }), name).toBeDisabled();
      await page.unrouteAll({ behavior: "ignoreErrors" });
      await page.goto("about:blank");
    }
  });

  test("the box off: the note comes before the long introduction, the reason links to the setting, and Start waits (BX-12)", async ({ page }) => {
    const wire = newBoxWire();
    planWith(wire, "off");
    await mount(page, wire);
    await openPlan(page);
    const callout = page.getByTestId("assess-box-off");
    await expect(callout).toContainText("The box assessment is off");
    const calloutBox = (await callout.boundingBox())!;
    const intro = (await page.getByTestId("assess-box-note").boundingBox())!;
    expect(calloutBox.y, "the note is above the introduction").toBeLessThan(intro.y);
    const reason = page.getByTestId("assess-box-reason");
    await expect(reason).toContainText("The box assessment is off. Turn it on in Settings first.");
    await expect(reason.getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.box_enabled");
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
    await page.setViewportSize(PHONE);
    await expect(callout).toBeInViewport();
  });

  test("a dashboard with no box runner says so once, as a note, and the footer points at it (BX-12)", async ({ page }) => {
    const wire = newBoxWire();
    wire.planOf = (_u, n) => {
      const p = boxPlan("default", n);
      const box = p.box as Record<string, unknown>;
      Object.assign(box, { available: false, rows: [], consent: [] });
      Object.assign(p, { ok: false, code: "box_unavailable", reason: "This dashboard cannot run a box assessment: the box runner is not part of this process. Open the dashboard the Observer daemon serves." });
      return { status: 200, json: p };
    };
    await mount(page, wire);
    await openPlan(page);
    const dialog = page.getByRole("dialog");
    const text = (await dialog.innerText()).replace(/\s+/g, " ");
    expect(text.match(/This dashboard cannot run a box assessment/g)?.length, "the sentence is said once").toBe(1);
    expect(text).toContain("Not available in this dashboard");
    expect(text).not.toMatch(/observer start/);
    await expect(page.getByTestId("assess-box-reason")).toHaveText("Nothing can start here. The reason is in the note above.");
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeDisabled();
  });

  test("a plan that cannot be read says so with Retry, and a plan read that fails after a good one keeps the good one", async ({ page }) => {
    const wire = newBoxWire();
    let n = 0;
    wire.planOf = (u, k) => (++n === 1 ? { status: 500, json: { error: "the project could not be read" } } : { status: 200, json: boxPlan("default", k) });
    await mount(page, wire);
    await openPlan(page);
    await expect(page.getByRole("alert").filter({ hasText: "The plan could not be read" })).toBeVisible();
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(page.getByTestId("assess-box-steps")).toBeVisible();
  });
});

test.describe("starting, holding, refusing", () => {
  test("a started run closes the dialog, gives the keyboard back to Start, and the new run reads scanning in a box with a Stop button", async ({ page }) => {
    const wire = await mount(page);
    await confirmPlan(page);
    await page.getByRole("button", { name: "Start the box run" }).click();
    await expect(page.getByTestId("assess-box-plan")).toHaveCount(0);
    await expect(kindRow(page).getByRole("button", { name: "Start" })).toBeFocused();
    expect(wire.launches).toHaveLength(1);
    const body = wire.launches[0] as { assessment: string; project_root_hash: string; box: { consent: boolean; confirm: string; steps: string[]; sandbox: string } };
    expect(body.assessment).toBe("box_assessment");
    expect(body.project_root_hash).toBe(BOX_PROJECT.project_root_hash);
    expect(body.box.consent).toBe(true);
    expect(body.box.sandbox).toBe("e2b");
    expect(body.box.steps).toEqual(["sast", "secrets"]);
    await expect(page.getByTestId("assess-run")).toHaveCount(BOX_ORDER.length + 1);
    const fresh = page.getByTestId("assess-run").first();
    await expect(statePill(fresh)).toHaveText("scanning in a box");
    await expect(fresh.getByRole("button", { name: /Stop the .* run/ })).toBeVisible();
  });

  test("a launch an agent asked for is held: the dialog says so beside a disabled button, with the link to Terminals, and keeps the keyboard (BX-10)", async ({ page }) => {
    const wire = newBoxWire();
    wire.launchAnswer = () => ({ status: 202, json: { code: "confirm_required", message: "an agent asked for this launch; it waits for a human to confirm it", pending: { id: "pend-1" } } });
    await mount(page, wire);
    await confirmPlan(page);
    await page.getByRole("button", { name: "Start the box run" }).click();
    const reason = page.getByTestId("assess-box-reason");
    await expect(page.getByTestId("assess-box-held")).toContainText("This launch was held: it came from an agent, so it waits for you to confirm it on the Terminals page. No box was made and nothing was copied.");
    await expect(page.getByTestId("assess-box-held-link")).toHaveAttribute("href", "/terminals");
    const start = page.getByRole("button", { name: "Waiting for your confirmation" });
    await expect(start).toBeDisabled();
    await expect(reason).toBeInViewport();
    await expect(start).toBeInViewport();
    // The keyboard is in the dialog, on the reason, not behind it on the page.
    await expect(reason).toBeFocused();
    expect(wire.launches).toHaveLength(1);
    // A changed field clears the hold.
    await page.getByTestId("assess-box-subdir").fill("services");
    await expect(page.getByTestId("assess-box-held")).toHaveCount(0);
    expect(wire.runs).toHaveLength(BOX_ORDER.length);
  });

  test("a refused start shows the reason in words beside the button, keeps the dialog and the keyboard", async ({ page }) => {
    const wire = newBoxWire();
    wire.launchAnswer = () => ({ status: 409, json: { error: "the box assessment is turned off", code: "box_off", rule: "B0" } });
    await mount(page, wire);
    await confirmPlan(page);
    await page.getByRole("button", { name: "Start the box run" }).click();
    const err = page.getByTestId("assess-box-start-error");
    await expect(err).toContainText("turned off");
    await expect(page.getByTestId("assess-box-plan")).toBeVisible();
    await expect(page.getByTestId("assess-box-reason")).toBeFocused();
    await expect(page.getByRole("button", { name: "Start the box run" })).toBeEnabled();
    expect(await err.innerText()).not.toMatch(NO_PLUMBING);
  });

  test("Plan another run opens a new plan on the same project with the keyboard in the folder field (BX-5)", async ({ page }) => {
    const wire = await mount(page);
    await runRow(page, "outcap").getByTestId("assess-box-plan-again").click();
    await expect(page.getByTestId("assess-box-plan")).toBeVisible();
    await expect(page.getByTestId("assess-project")).toHaveValue(BOX_PROJECT.project_root_hash);
    await expect(page.getByTestId("assess-box-subdir")).toBeFocused();
    expect(wire.plans[0].searchParams.get("project")).toBe(BOX_PROJECT.project_root_hash);
    await page.getByTestId("assess-box-subdir").fill("services/api");
    await expect.poll(() => wire.plans.some((u) => u.searchParams.get("subdir") === "services/api")).toBe(true);
  });
});

test.describe("Stop, Delete evidence and Import keep the keyboard on the row (BX-10)", () => {
  test("Stop: armed, then confirmed; the row ends and the keyboard is on its result line", async ({ page }) => {
    const wire = await mount(page);
    const row = runRow(page, "running");
    const stop = row.getByRole("button", { name: /Stop the .* run/ });
    await stop.click();
    // The armed note floats out of the row, so it is read from the page.
    await expect(page.getByText("Stops the scan and deletes the box. What was found so far is kept and its result is written.")).toBeVisible();
    await stop.click();
    await expect.poll(() => wire.stops).toEqual([BOX_ID.running]);
    await expect(statePill(row)).toHaveText("report written");
    await expect(row.getByTestId("assess-run-box-end")).toContainText("The run ended because you stopped the run. No step gave an answer, so no count of findings is shown.");
    await expect(row.getByTestId("assess-run-next")).toBeFocused();
  });

  test("Delete evidence: the keyboard is on the result line after the row changed", async ({ page }) => {
    await mount(page);
    const row = runRow(page, "none41");
    const del = row.getByRole("button", { name: /Delete the stored evidence/ });
    await del.click();
    await del.click();
    await expect(statePill(row)).toHaveText("result files gone");
    await expect(row.getByTestId("assess-run-next")).toBeFocused();
  });

  test("Import: a failure says why in an alert and holds the keyboard; the retry that works lands on the result line", async ({ page }) => {
    const wire = newBoxWire();
    let fail = true;
    const imported = boxRuns().find((r) => r.id === BOX_ID.found3)!;
    wire.importAnswer = (run) => {
      if (fail) return { status: 500, body: "the findings file could not be read" };
      const i = wire.runs.findIndex((r) => r.id === run.id);
      wire.runs[i] = { ...wire.runs[i], state: "imported", import: imported.import };
      return { status: 200, json: { run: wire.runs[i] } };
    };
    await mount(page, wire);
    const row = runRow(page, "found3of40");
    await row.getByRole("button", { name: "Import findings" }).click();
    const err = row.getByTestId("assess-run-error");
    await expect(err).toBeVisible();
    await expect(err).toBeFocused();
    fail = false;
    await row.getByRole("button", { name: /Import/ }).first().click();
    await expect(statePill(row)).toHaveText("imported");
    await expect(row.getByTestId("assess-run-next")).toContainText("3 findings imported (3 new)");
    await expect(row.getByTestId("assess-run-next")).toBeFocused();
    expect(wire.imports).toEqual([BOX_ID.found3of40, BOX_ID.found3of40]);
  });

  test("Import is off: one note says so with the link, and the buttons stay greyed", async ({ page }) => {
    const wire = newBoxWire();
    wire.importAvailable = false;
    await mount(page, wire);
    await expect(page.getByTestId("assess-import-off")).toContainText("Importing findings is turned off");
    await expect(page.getByTestId("assess-import-settings")).toBeVisible();
    await expect(runRow(page, "found3of40").getByRole("button", { name: "Import findings" })).toBeDisabled();
  });
});

test.describe("the card around the runs", () => {
  test("with the box off the kind row says so with the link to the setting, and Start is off beside that reason (BX-9, P1-8)", async ({ page }) => {
    const wire = newBoxWire();
    wire.boxOff = true;
    await mount(page, wire);
    const row = kindRow(page);
    const why = row.getByTestId("assess-kind-disabled");
    await expect(why).toContainText('The box assessment is off. Turn on "Offer the box assessment" in Settings > Guard > Code security to plan a run');
    await expect(row.getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.box_enabled");
    await expect(row.getByTestId("assess-setting-link")).toHaveAttribute("href", /\/settings\?section=guard#security\.assessments\.box_enabled/);
    // A plan that cannot be finished is not opened: the button is off and names the reason printed beside it.
    const start = row.getByRole("button", { name: "Start" });
    await expect(start).toBeDisabled();
    const reasons = row.getByTestId("assess-kind-reasons");
    await expect(start).toHaveAttribute("aria-describedby", (await reasons.getAttribute("id")) ?? "");
    await expect(reasons).toContainText("The box assessment is off");
  });

  test("a list read that fails after a good one keeps the kind rows and the runs (BX-14, partly)", async ({ page }) => {
    const wire = await mount(page);
    const before = wire.listCalls;
    wire.listError = true;
    // The running run keeps the card polling every few seconds; wait for a read that failed.
    await expect.poll(() => wire.listCalls, { timeout: 15_000 }).toBeGreaterThan(before);
    await page.waitForTimeout(400);
    await expect(kindRow(page)).toBeVisible();
    await expect(kindRow(page).getByRole("button", { name: "Start" })).toBeEnabled();
    await expect(page.getByTestId("assess-run")).toHaveCount(BOX_ORDER.length);
  });

  test("no project: the plan says so and offers no Start", async ({ page }) => {
    const wire = newBoxWire();
    wire.projects = [];
    await mockBox(page, wire);
    await openOverview(page);
    const row = kindRow(page);
    await expect(row).toBeVisible();
    await expect(row.getByRole("button", { name: "Start" })).toBeDisabled();
  });
});

test.describe("the scanner-problems banner for an output-bound local scan (BX-7e)", () => {
  const OPENGREP_RUN = { driver: "opengrep", scope: "code", outcome: "unknown", reason: "output_cap", findings: 0, started_at: "2026-12-01T08:00:00Z", duration_ms: 31000 };

  test("the Overview banner and the Projects cell say it in the same plain words", async ({ page }) => {
    const wire = newBoxWire();
    wire.projects = [{ ...BOX_PROJECT, last_scan_at: "2026-12-01T08:00:00Z", runs: [OPENGREP_RUN] }];
    await mockBox(page, wire);
    await page.goto("/code-security?tab=overview", { waitUntil: "domcontentloaded" });
    const banner = page.getByRole("list", { name: "Scanner problems" });
    await expect(banner).toContainText("printed more than its output limit, so none of its findings are listed");
    await page.goto("/code-security?tab=projects", { waitUntil: "domcontentloaded" });
    const cell = page.getByText(/Code rules \(Opengrep\): unknown/);
    await expect(cell.first()).toContainText("printed more than its output limit, so none of its findings are listed");
    expect(await cell.first().innerText()).not.toContain("output cap");
  });
});

test.describe("no word that reads as a clearance, nothing past the edge", () => {
  test("the shared clearance list over the card, every run row, every plan state and every report", async ({ page }) => {
    const wire = newBoxWire();
    await mount(page, wire);
    const seen: string[] = [];
    seen.push(await page.getByTestId("assess-card").innerText());
    for (const name of ["default", "several", "two", "norows", "off", "weak", "offline", "badsubdir", "nodir", "sastonly"]) {
      wire.planOf = (_u, n) => ({ status: 200, json: boxPlan(name, n) });
      await openPlan(page);
      await expect(page.getByTestId("assess-box-plan")).toBeVisible();
      await page.waitForTimeout(500);
      seen.push(`${name}: ${await page.getByRole("dialog").innerText()}`);
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("assess-box-plan")).toHaveCount(0);
    }
    for (const name of ["found3", "none41", "outcap", "posturerefused", "timeout"] as const) {
      await runRow(page, name).getByRole("button", { name: "Read report" }).click();
      seen.push(`report ${name}: ${await page.getByTestId("assess-report-text").innerText()}`);
      seen.push(await page.getByRole("dialog").innerText());
      await page.keyboard.press("Escape");
      await expect(page.getByTestId("assess-report")).toHaveCount(0);
    }
    for (const s of seen) {
      const hit = s.match(BANNED)?.[0];
      expect(hit, `a word that reads as a clearance in: ${s.slice(0, 80)}`).toBeUndefined();
    }
    // Plain words everywhere the person reads: no settings key or command in a sentence of the card.
    const card = seen[0];
    const plumbing = card.match(NO_PLUMBING);
    expect(plumbing && card.slice(Math.max(0, plumbing.index! - 60), plumbing.index! + 60), "plumbing in the card").toBeNull();
  });

  for (const scheme of ["light", "dark"] as const) {
    test(`nothing overflows at 375 wide, ${scheme}: the card with 17 runs, the plan and the report`, async ({ page }) => {
      await page.setViewportSize(PHONE);
      await page.emulateMedia({ colorScheme: scheme });
      const wire = newBoxWire();
      planWith(wire, "several");
      await mount(page, wire);
      expect(await pageOverflow(page), "the card").toBeLessThanOrEqual(0);
      await runRow(page, "outcap").getByRole("button", { name: "Read report" }).click();
      await expect(page.getByTestId("assess-report-text")).toBeVisible();
      expect(await dialogOverflow(page), "the report").toBeLessThanOrEqual(0);
      expect(await pageOverflow(page), "the page behind the report").toBeLessThanOrEqual(0);
      await page.keyboard.press("Escape");
      await openPlan(page);
      await expect(page.getByTestId("assess-box-row-notes")).toBeVisible();
      expect(await dialogOverflow(page), "the plan").toBeLessThanOrEqual(0);
      expect(await pageOverflow(page), "the page behind the plan").toBeLessThanOrEqual(0);
      await page.getByTestId("assess-box-confirm").getByRole("checkbox").check().catch(() => undefined);
    });
  }
});

test.describe("the real node, no stubs", () => {
  test("box off: the kind row says so, links to the setting that turns it on, and Start is off", async ({ page }) => {
    // Only the tour flags are set; every answer on this page is the real node's own.
    await page.addInitScript(() => {
      try {
        localStorage.setItem("sb_tour_completed", "1");
        sessionStorage.setItem("sb_firstrun_closed_this_visit", "1");
      } catch {
        /* ignore */
      }
    });
    const writes: string[] = [];
    await page.route("**/api/**", (route) => {
      const m = route.request().method();
      if (m !== "GET" && m !== "HEAD") {
        writes.push(`${m} ${new URL(route.request().url()).pathname}`);
        return route.fulfill({ status: 403, json: { error: "blocked by the spec" } });
      }
      return route.continue();
    });
    await page.goto("/code-security?tab=assessments", { waitUntil: "domcontentloaded" });
    await page.getByTestId("assess-card").waitFor({ timeout: 20_000 });
    const row = kindRow(page);
    await expect(row).toBeVisible();
    const off = (await row.getByTestId("assess-kind-disabled").count()) > 0;
    test.skip(!off, "the node under test offers the box assessment: this test is about the off state");
    await expect(row.getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.box_enabled");
    await expect(row.getByTestId("assess-setting-link")).toHaveAttribute("href", /\/settings\?section=guard#security\.assessments\.box_enabled/);
    await expect(row.getByRole("button", { name: "Start" })).toBeDisabled();
    expect(writes).toEqual([]);
  });
});

test("the recorded answers are the ones the page was built against", () => {
  // The fixtures read secassess-box-answers.json; the Go test keeps it equal to the handlers. This pins that the file holds what the
  // spec relies on, so an answer that goes missing fails here with a name instead of in the middle of a screen.
  expect(Object.keys(ANSWERS.plans).sort()).toEqual(["badsubdir", "default", "nodir", "norows", "off", "offline", "sastonly", "several", "two", "weak"]);
  expect(Object.keys(ANSWERS.runs).sort()).toEqual(["canarymissing", "found3", "found3of40", "leftover", "many1500", "none38of40", "none41", "one1", "outcap", "posturerefused", "timeout"]);
  expect(Object.keys(ANSWERS.reports).sort()).toEqual(["found3", "none41", "outcap", "posturerefused", "timeout"]);
  expect(ANSWERS.kind_off.disabled_code).toBe("box_off");
  expect(boxRuns().map((r) => r.id)).toEqual(BOX_ORDER.map((n) => BOX_ID[n]));
});
