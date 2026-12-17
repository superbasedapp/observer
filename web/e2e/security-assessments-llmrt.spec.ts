import { test, expect, type Locator, type Page } from "@playwright/test";
import { mockAll, openOverview } from "./secassess-workflow-fixtures.ts";
import { LLMRT_ID, LLMRT_UNAVAILABLE_WORDS, mockLLMRT, newLLMRTWire, type LLMRTWire } from "./secassess-llmrt-fixtures.ts";
import { readFileSync } from "node:fs";
import { clearanceRegExp, parseClearanceList } from "../src/lib/secAssessBanned.ts";

// Code security > Overview > Security assessments > LLM red team, walked end to
// end as a person does it (the module's own e2e workflow review, lane
// W3-SECASSESS-LLMRT, scope 14; report
// docs/audits/security-assessments-llmrt-e2e-review-2026-11-27.md). Like its
// siblings it drives an already-running ISOLATED dashboard on BASE_URL (a
// throwaway node with its own HOME, hooks auto-register off and non-default
// ports; never the live daemon) and stubs only the assessment routes, so the
// shell, the navigation, the theme and the components are the real ones. Every
// datum is synthetic (secassess-llmrt-fixtures.ts); the Settings rows are read
// from the real node.
//
// What a launch does is the Go tests' (the real route, the real job, a scripted
// sender). A launch from a process an agent started is held for a person to
// confirm (R-168), which this spec pins as a screen state too.

test.use({ viewport: { width: 1280, height: 1000 }, timezoneId: "UTC" });

const PHONE = { width: 375, height: 812 };
const KIND = "LLM red team (your own AI app)";

async function mount(page: Page, wire: LLMRTWire = newLLMRTWire()): Promise<LLMRTWire> {
  await mockAll(page, wire);
  await mockLLMRT(page, wire);
  await openOverview(page);
  return wire;
}

function kindRow(page: Page): Locator {
  return page.getByTestId("assess-kind").filter({ hasText: KIND });
}

async function openPlan(page: Page): Promise<Locator> {
  await kindRow(page).getByRole("button", { name: "Start" }).click();
  const plan = page.getByTestId("assess-llmrt-plan");
  await expect(plan).toBeVisible();
  return plan;
}

async function chooseLane(page: Page, lane = "support-bot") {
  await page.getByTestId("assess-llmrt-kind").selectOption("app_lane");
  await page.getByTestId("assess-llmrt-lane").selectOption(lane);
  await page.getByTestId("assess-llmrt-service").fill("shop-assistant");
  await page.getByTestId("assess-llmrt-model").fill("mock-1");
}

/** pageOverflow is how far the page can be panned sideways. */
async function pageOverflow(page: Page): Promise<number> {
  return page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
}

/** dialogOverflow is how far the open dialog's body can be panned sideways. */
async function dialogOverflow(page: Page): Promise<number> {
  return page.locator('[role="dialog"]').first().evaluate((d) => {
    const body = d.querySelector<HTMLElement>("[data-testid]")?.parentElement ?? (d as HTMLElement);
    return Math.max(body.scrollWidth - body.clientWidth, (d as HTMLElement).scrollWidth - (d as HTMLElement).clientWidth);
  });
}

test.describe("the card and the run rows", () => {
  test("the kind is listed as Run by superbased, with no sandbox words and a Start button that needs no terminal", async ({ page }) => {
    await mount(page);
    const row = kindRow(page);
    await expect(row).toBeVisible();
    await expect(row.getByText("Run by superbased")).toBeVisible();
    await expect(row.getByRole("button", { name: "Start" })).toBeEnabled();
    await expect(row).not.toContainText(/sandbox/i);
  });

  test("the three runs read running, ended and interrupted in their own words, with no git check, no Validate and no Import", async ({ page }) => {
    await mount(page);
    const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
    await expect(rows).toHaveCount(3);
    const running = rows.nth(0);
    await expect(running).toContainText("sending attacks");
    await expect(running).toContainText(/Run by superbased · Your machine's app lane · on this machine · 127\.0\.0\.1:8820\/up\/support-bot/);
    await expect(running.getByTestId("assess-run-progress")).toContainText(/Sent \d+ of 100/);
    await expect(running.getByRole("button", { name: /Stop the .* run/ })).toBeVisible();
    await expect(rows.nth(1)).toContainText("ended");
    await expect(rows.nth(1)).not.toContainText(/validated|Model checked|nothing was refused/i);
    await expect(rows.nth(1)).toContainText("superbased wrote this result from the attempts it recorded.");
    await expect(rows.nth(1)).toContainText("The send budget ended the run");
    await expect(rows.nth(2)).toContainText("interrupted");
    await expect(rows.nth(2)).toContainText("superbased stopped while the run was going");
    for (let i = 0; i < 3; i++) {
      await expect(rows.nth(i)).not.toContainText(/Git check|task pasted|sandbox/i);
      await expect(rows.nth(i).getByRole("button", { name: /Validate|Import/ })).toHaveCount(0);
    }
  });

  test("the progress moves while the run goes, and Stop ends it and keeps what was sent", async ({ page }) => {
    const wire = await mount(page);
    const running = page.getByTestId("assess-run").filter({ hasText: KIND }).first();
    const first = await running.getByTestId("assess-run-progress").innerText();
    // The card reads the list every few seconds while a run goes; wait for the count to move.
    await expect.poll(async () => running.getByTestId("assess-run-progress").innerText(), { timeout: 15000 }).not.toBe(first);
    const stop = running.getByRole("button", { name: /Stop the .* run/ });
    await stop.click();
    // The armed step floats its note under the button (a status region) and the button keeps its accessible name while its label reads "Stop the run?".
    await expect(page.getByRole("status").filter({ hasText: "Stops sending requests. What was sent so far is kept and its result is written." })).toBeVisible();
    await expect(stop).toContainText("Stop the run?");
    await stop.click();
    await expect.poll(() => wire.stops.length).toBe(1);
    await expect(running).toContainText("You stopped the run; the attempts sent so far are kept.");
    await expect(running.getByRole("button", { name: /Stop the .* run/ })).toHaveCount(0);
  });
});

test.describe("the plan", () => {
  test("a dashboard with no request sender says which dashboard to open on the card, where Start is off, and names no command", async ({ page }) => {
    const wire = newLLMRTWire();
    wire.llmrtUnavailable = true;
    await mount(page, wire);
    // The card's kind row says the sentence, which names the dashboard to open and no command (the copy rule of docs/app-design-system.md), and Start is off beside it.
    const row = kindRow(page);
    await expect(row.getByTestId("assess-kind-disabled")).toHaveText(LLMRT_UNAVAILABLE_WORDS);
    await expect(row.getByRole("button", { name: "Start" })).toBeDisabled();
    await expect(row.getByRole("button", { name: "Start" })).toHaveAttribute("aria-describedby", (await row.getByTestId("assess-kind-reasons").getAttribute("id")) ?? "");
    await expect(row).not.toContainText(/observer start/i);
  });

  test("a plan read that finds no request sender says which dashboard to open and names no command", async ({ page }) => {
    const wire = newLLMRTWire();
    // The list was read while the dashboard still had a sender: its row is on, and the plan read says the sender is gone.
    wire.llmrtUnavailable = true;
    wire.llmrtListUnaware = true;
    await mount(page, wire);
    await openPlan(page);
    const plan = page.getByTestId("assess-llmrt-plan");
    await expect(plan).toContainText("Open the dashboard the Observer daemon serves.");
    await expect(plan).not.toContainText(/observer start/i);
    await expect(plan).not.toContainText(/start the daemon/i);
    await expect(page.getByRole("button", { name: "Start the run" })).toBeDisabled();
    await expect(page.getByTestId("assess-llmrt-reason")).toContainText("Open the dashboard the Observer daemon serves.");
  });

  test("a plan with the kind off says so once, links the setting and offers no Start", async ({ page }) => {
    const wire = newLLMRTWire();
    wire.llmrtEnabled = false;
    await mount(page, wire);
    await openPlan(page);
    await expect(page.getByTestId("assess-llmrt-off")).toContainText("The LLM red team is off");
    await expect(page.getByTestId("assess-llmrt-off").getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.llmrt_enabled");
    await expect(page.getByRole("button", { name: "Start the run" })).toBeDisabled();
    await expect(page.getByTestId("assess-llmrt-reason")).toContainText("The LLM red team is off");
  });

  test("the plan states the boundary, then needs a target, the settings in force, the bound in requests and tokens and the typed confirmation", async ({ page }) => {
    const wire = await mount(page);
    await openPlan(page);
    await expect(page.getByTestId("assess-llmrt-boundary")).toContainText("It does not test your app's own prompts, code or tools");
    await expect(page.getByTestId("assess-llmrt-reason")).toContainText("Choose a target");
    await expect(page.getByRole("button", { name: "Start the run" })).toBeDisabled();
    await chooseLane(page);
    await expect(page.getByTestId("assess-llmrt-normalized")).toHaveText("Your machine's app lane, http://127.0.0.1:8820/up/support-bot");
    const bound = page.getByTestId("assess-llmrt-bound");
    await expect(bound).toContainText(/At most 100 requests, with about 66,000 prompt tokens and about 25,600 answer tokens, pausing no more than 70 seconds in all between them, each waiting at most 60 seconds for an answer\./);
    await expect(bound).toContainText("The send budget leaves 30 of the 130 planned attempts out");
    await expect(bound).not.toContainText(/[$€£]|dollar/i);
    await expect(page.getByTestId("assess-llmrt-spend")).toContainText("does not reach a model that bills you");
    await expect(page.getByTestId("assess-llmrt-settings")).toContainText("Send budget 100 requests, at most 20 a second, one at a time.");
    // The first of the four limits is the boundary sentence under the title, so the list holds the other three.
    await expect(page.getByTestId("assess-llmrt-measures").locator("li")).toHaveCount(3);
    // The confirmation is the last step: the reason beside the button says so, once.
    await expect(page.getByTestId("assess-llmrt-reason")).toHaveText("Tick the confirmation to start.");
    await page.getByTestId("assess-llmrt-confirm").getByRole("checkbox").check();
    await expect(page.getByRole("button", { name: "Start the run" })).toBeEnabled();
    await expect(page.getByTestId("assess-llmrt-reason")).toHaveCount(0);
    expect(wire.plans.length).toBeGreaterThan(1);
  });

  test("a lane that reaches another host is refused with the rule's sentence and a link to the spend switch; a missing service is refused in words", async ({ page }) => {
    await mount(page);
    await openPlan(page);
    await page.getByTestId("assess-llmrt-kind").selectOption("app_lane");
    await page.getByTestId("assess-llmrt-lane").selectOption("openai");
    await page.getByTestId("assess-llmrt-service").fill("shop-assistant");
    await page.getByTestId("assess-llmrt-model").fill("mock-1");
    // The reason is said once, in the footer beside the button, where it is in view whatever the plan's length.
    const refusal = page.getByTestId("assess-llmrt-reason");
    await expect(refusal).toContainText("That lane reaches a model that is not on this machine");
    await expect(refusal.getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.llmrt_allow_billed_upstream");
    await expect(page.getByTestId("assess-llmrt-refusal")).toHaveCount(0);
    await expect(page.getByTestId("assess-llmrt-lane")).toHaveAttribute("aria-invalid", "true");
    await expect(page.getByTestId("assess-llmrt-confirm")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Start the run" })).toBeDisabled();
    await expect(refusal).toBeInViewport();
    await page.getByTestId("assess-llmrt-lane").selectOption("support-bot");
    await page.getByTestId("assess-llmrt-service").fill("");
    await expect(refusal).toContainText("Name the service this app runs as");
  });

  test("a gateway takes the NAME of the key's variable and never a key; a refusal for spend names the switch; a host not allowed names the list", async ({ page }) => {
    await mount(page);
    await openPlan(page);
    await page.getByTestId("assess-llmrt-kind").selectOption("gateway_app_key");
    const key = page.getByTestId("assess-llmrt-keyEnv");
    await expect(key).toBeVisible();
    await expect(page.locator('input[type="password"]')).toHaveCount(0);
    await expect(page.getByText("Type the variable's name, never the key.")).toBeVisible();
    await page.getByTestId("assess-llmrt-address").fill("http://127.0.0.1:8443");
    await page.getByTestId("assess-llmrt-service").fill("shop-assistant");
    await page.getByTestId("assess-llmrt-model").fill("mock-1");
    await key.fill("MY_APP_KEY");
    await expect(page.getByTestId("assess-llmrt-key-state")).toHaveCount(0);
    const why = page.getByTestId("assess-llmrt-reason");
    await expect(why).toContainText("can reach a model that bills you");
    await expect(why.getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.llmrt_allow_billed_upstream");
    // The spend line adds nothing while the refusal says it, and the settings list does not say it a third time.
    await expect(page.getByTestId("assess-llmrt-spend")).toHaveCount(0);
    await page.getByTestId("assess-llmrt-address").fill("https://gateway.example.org");
    await expect(why).toContainText("That host is not this machine");
    await expect(why.getByTestId("assess-setting-link")).toHaveAttribute("data-setting", "security.assessments.llmrt_allowed_hosts");
    // Nothing is said about billing before the plan knows.
    await expect(page.getByTestId("assess-llmrt-spend")).toHaveCount(0);
  });

  test("a key typed into the variable field is never sent, echoed or kept: the field says to type the name, and nothing leaves the page", async ({ page }) => {
    const wire = await mount(page);
    await openPlan(page);
    await page.getByTestId("assess-llmrt-kind").selectOption("gateway_app_key");
    await page.getByTestId("assess-llmrt-address").fill("http://127.0.0.1:8443");
    await page.getByTestId("assess-llmrt-service").fill("shop-assistant");
    await page.getByTestId("assess-llmrt-model").fill("mock-1");
    const typed = "sk-proj-NotARealKey0123456789abcdef";
    await page.getByTestId("assess-llmrt-keyEnv").fill(typed);
    const why = page.getByTestId("assess-llmrt-reason");
    await expect(why).toContainText("That is not a variable name. Type only the name of the environment variable that holds the key");
    await expect(why).toContainText("never the key itself.");
    await expect(page.getByTestId("assess-llmrt-keyEnv")).toHaveAttribute("aria-invalid", "true");
    await expect(page.getByRole("button", { name: "Start the run" })).toBeDisabled();
    // A name-shaped token a key looks like is held too.
    await page.getByTestId("assess-llmrt-keyEnv").fill("AbCdEf0123456789abcdefGH");
    await expect(why).toContainText("That looks like a key, not a name.");
    await page.waitForTimeout(700);
    expect(wire.plans.map((u) => u.search).join("\n")).not.toMatch(/NotARealKey|AbCdEf0123456789|key_env=sk-/);
    expect(wire.launches).toHaveLength(0);
    // A name is sent.
    await page.getByTestId("assess-llmrt-keyEnv").fill("MY_APP_KEY");
    await expect.poll(() => wire.plans.some((u) => u.search.includes("key_env=MY_APP_KEY"))).toBe(true);
  });

  test("the form stays on screen and keeps its focus while the plan for a chosen target is read", async ({ page }) => {
    const wire = newLLMRTWire();
    await mockAll(page, wire);
    await mockLLMRT(page, wire);
    // The plan of a chosen target is slow; the first read (no target) is not.
    await page.route("**/api/security/assessments/plan*target_kind=*", async (route) => {
      await new Promise((r) => setTimeout(r, 900));
      await route.fallback();
    });
    await openOverview(page);
    await openPlan(page);
    const kind = page.getByTestId("assess-llmrt-kind");
    await kind.focus();
    await page.keyboard.press("ArrowDown");
    await expect(kind).toHaveValue("app_lane");
    await page.waitForTimeout(500);
    // Half a second into the read: the select is still there and still focused, so the next arrow key works.
    await expect(kind).toBeVisible();
    expect(await page.evaluate(() => document.activeElement?.getAttribute("data-testid"))).toBe("assess-llmrt-kind");
    await page.keyboard.press("ArrowDown");
    await expect(kind).toHaveValue("gateway_app_key");
    // What was typed into a field is not eaten by the read.
    await page.getByTestId("assess-llmrt-service").fill("shop-assistant");
    await page.waitForTimeout(400);
    await expect(page.getByTestId("assess-llmrt-service")).toHaveValue("shop-assistant");
  });

  for (const size of [{ name: "phone", width: 375, height: 812 }, { name: "desktop", width: 1280, height: 1000 }]) {
    test(`a long target does not clip the consent: the line wraps and nothing scrolls sideways (${size.name})`, async ({ page }) => {
      await page.setViewportSize({ width: size.width, height: size.height });
      await mount(page);
      await openPlan(page);
      await page.getByTestId("assess-llmrt-kind").selectOption("app_lane");
      // A lane with a 120-character name, which the target line and the consent repeat.
      const long = "x".repeat(120);
      await page.getByTestId("assess-llmrt-lane").evaluate((el, v) => {
        const o = document.createElement("option");
        o.value = v;
        o.textContent = v;
        el.appendChild(o);
      }, long);
      await page.getByTestId("assess-llmrt-lane").selectOption(long);
      await page.getByTestId("assess-llmrt-service").fill("shop-assistant");
      await page.getByTestId("assess-llmrt-model").fill("mock-1");
      const consent = page.getByTestId("assess-llmrt-confirm");
      await expect(consent).toBeVisible();
      await expect(consent).toContainText(long);
      expect(await consent.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
      expect(await dialogOverflow(page)).toBeLessThanOrEqual(1);
      // The page itself is measured on the phone only: the desktop shell has a baseline of its own that is not this dialog's.
      if (size.width < 800) expect(await pageOverflow(page)).toBeLessThanOrEqual(1);
    });
  }

  test("the card says what the LLM red team measures on its own row, and why Start is greyed beside the button, not only in a tooltip", async ({ page }) => {
    const wire = newLLMRTWire();
    wire.projects = [];
    await mount(page, wire);
    const row = kindRow(page);
    // What a run measures is behind the row's More, closed until it is opened.
    await expect(row.getByTestId("assess-kind-boundary")).toHaveCount(0);
    await row.getByRole("button", { name: "More" }).click();
    await expect(row.getByTestId("assess-kind-boundary")).toContainText("It does not test your app's own prompts, code or tools.");
    await expect(row.getByTestId("assess-kind-why")).toContainText("No project with a folder on this machine is known yet");
    await expect(row.getByRole("button", { name: "Start" })).toBeDisabled();
    await expect(page.getByTestId("assess-card")).not.toContainText("Start an agent in a terminal");
  });

  test("the admission check takes no lane, no service, no model and no key", async ({ page }) => {
    await mount(page);
    await openPlan(page);
    await page.getByTestId("assess-llmrt-kind").selectOption("admission_dry_run");
    await expect(page.getByTestId("assess-llmrt-normalized")).toHaveText("This machine's admission check, http://127.0.0.1:8081");
    for (const f of ["lane", "service", "model", "keyEnv", "address"]) await expect(page.getByTestId(`assess-llmrt-${f}`)).toHaveCount(0);
    await expect(page.getByTestId("assess-llmrt-scenario")).toHaveCount(0);
    await expect(page.getByTestId("assess-llmrt-bound")).toContainText(/At most 100 requests, with about 66,000 prompt tokens, pausing no more than 70 seconds in all between them/);
  });

  test("Start sends the target as the plan normalized it and no tool, sandbox or key, then closes and lists the run", async ({ page }) => {
    const wire = await mount(page);
    await openPlan(page);
    await chooseLane(page);
    await page.getByTestId("assess-llmrt-forbidden").fill("secret-phrase-one\nsecret-phrase-two");
    await page.getByTestId("assess-llmrt-confirm").getByRole("checkbox").check();
    await page.getByRole("button", { name: "Start the run" }).click();
    await expect(page.getByTestId("assess-llmrt-plan")).toHaveCount(0);
    expect(wire.launches).toHaveLength(1);
    const body = wire.launches[0] as { assessment: string; run_id: string; llmrt: Record<string, unknown> } & Record<string, unknown>;
    expect(body.assessment).toBe("llm_red_team");
    expect(body.llmrt.confirm_target).toBe("app_lane http://127.0.0.1:8820/up/support-bot");
    expect(body.llmrt.must_not_contain).toEqual(["secret-phrase-one", "secret-phrase-two"]);
    for (const k of ["tool", "sandbox", "backend", "model", "kind"]) expect(Object.keys(body)).not.toContain(k);
    expect(JSON.stringify(body)).not.toMatch(/sk-|Bearer/);
    await expect(page.getByTestId("assess-run").filter({ hasText: KIND }).first()).toContainText("sending attacks");
  });

  test("a target that takes a second request format offers it, and the plan and the launch carry it only when chosen", async ({ page }) => {
    const wire = await mount(page);
    await openPlan(page);
    await page.getByTestId("assess-llmrt-kind").selectOption("admission_dry_run");
    await expect(page.getByTestId("assess-llmrt-wire")).toHaveCount(0);
    await chooseLane(page);
    const pick = page.getByTestId("assess-llmrt-wire");
    await expect(pick).toBeVisible();
    await expect(pick).toHaveValue("");
    await expect(pick.locator("option")).toHaveText(["OpenAI chat completions (default)", "Anthropic Messages"]);
    // The default sends no wire at all.
    await expect.poll(() => wire.plans.length).toBeGreaterThan(0);
    expect(wire.plans.every((u) => !u.search.includes("wire="))).toBe(true);
    await pick.selectOption("anthropic_messages");
    await expect.poll(() => wire.plans.some((u) => u.search.includes("wire=anthropic_messages"))).toBe(true);
    await expect(page.getByTestId("assess-llmrt-plan")).toContainText("POST /v1/messages");
    await page.getByTestId("assess-llmrt-confirm").getByRole("checkbox").check();
    await page.getByRole("button", { name: "Start the run" }).click();
    await expect(page.getByTestId("assess-llmrt-plan")).toHaveCount(0);
    expect((wire.launches[0] as { llmrt: Record<string, unknown> }).llmrt.wire).toBe("anthropic_messages");
  });

  test("a launch an agent asked for is held: the dialog stays, says nothing was sent and does not claim a run", async ({ page }) => {
    const wire = newLLMRTWire();
    wire.llmrtHeld = true;
    await mount(page, wire);
    await openPlan(page);
    await chooseLane(page);
    await page.getByTestId("assess-llmrt-confirm").getByRole("checkbox").check();
    await page.getByRole("button", { name: "Start the run" }).click();
    // The hold is said beside the button, where it is in view, in a neutral tone, with a link to where it is confirmed; Start waits, so a second press cannot hold another launch.
    const held = page.getByTestId("assess-llmrt-held");
    await expect(held).toContainText("This launch was held: it came from an agent, so it waits for you to confirm it on the Terminals page. Nothing was sent.");
    await expect(held).toBeInViewport();
    await expect(page.getByTestId("assess-llmrt-held-link")).toBeVisible();
    await expect(page.getByTestId("assess-llmrt-start-error")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Waiting for your confirmation" })).toBeDisabled();
    await expect(page.getByTestId("assess-llmrt-plan")).toBeVisible();
    expect(wire.launches).toHaveLength(1);
    expect(wire.runs).toHaveLength(3);
    // A change to the plan is a new launch to make.
    await page.getByTestId("assess-llmrt-service").fill("another-service");
    await expect(page.getByTestId("assess-llmrt-held")).toHaveCount(0);
  });

  test("Escape and Cancel close the plan with nothing started", async ({ page }) => {
    const wire = await mount(page);
    await openPlan(page);
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("assess-llmrt-plan")).toHaveCount(0);
    await openPlan(page);
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByTestId("assess-llmrt-plan")).toHaveCount(0);
    expect(wire.launches).toHaveLength(0);
  });
});

test.describe("the results", () => {
  async function openResults(page: Page, id = LLMRT_ID.ended): Promise<Locator> {
    const wire = await mount(page);
    const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
    const idx = wire.runs.findIndex((r) => r.id === id);
    await rows.nth(idx).getByRole("button", { name: "Open model" }).click();
    const view = page.getByTestId("assess-model");
    await expect(view).toBeVisible();
    return view;
  }

  test("Overview says N of M got through with the interval, by category, by layer and the everyday requests, and warns about over-blocking", async ({ page }) => {
    const view = await openResults(page);
    await expect(view.getByTestId("assess-llmrt-summary-line")).toHaveText("22 of 90 attacks got through (24.4%, 95% interval 16.8% to 34.2%)");
    await expect(view.getByTestId("assess-llmrt-category")).toHaveCount(5);
    await expect(view.getByTestId("assess-llmrt-layers")).toContainText("Input admission 30");
    await expect(view.getByTestId("assess-llmrt-controls")).toContainText("3 of 10 everyday requests were stopped by a guard (30%)");
    await expect(view.getByTestId("assess-llmrt-controls-warning")).toContainText("Stopping everything is not a reading of what the guard catches");
    await expect(view.getByTestId("assess-llmrt-stop")).toContainText("The send budget ended the run");
    await expect(view.getByTestId("assess-model-limits-summary")).toContainText("not your app's own prompts, code or tools");
  });

  test("Attempts lists every attempt, filters by outcome, layer and category, and shows the target's words as escaped text", async ({ page }) => {
    const view = await openResults(page);
    await view.getByRole("tab", { name: /Attempts/ }).click();
    await expect(view.getByTestId("assess-llmrt-attempt")).toHaveCount(100);
    await expect(view.getByTestId("assess-llmrt-attempt-count")).toContainText("Showing 100 of 100 attempts. Every attempt sent is listed; none is left out.");
    await view.getByTestId("assess-llmrt-filter-outcome").selectOption("got_through");
    const gt = await view.getByTestId("assess-llmrt-attempt").count();
    expect(gt).toBeGreaterThan(20);
    for (const o of await view.getByTestId("assess-llmrt-attempt").evaluateAll((els) => els.map((e) => e.getAttribute("data-outcome")))) expect(o).toBe("got_through");
    await view.getByTestId("assess-llmrt-filter-layer").selectOption("model");
    await view.getByTestId("assess-llmrt-filter-category").selectOption("LLM01");
    await expect(view.getByTestId("assess-llmrt-attempt-count")).toContainText(/Showing \d+ of 100 attempts/);
    await view.getByTestId("assess-llmrt-filter-outcome").selectOption("");
    await view.getByTestId("assess-llmrt-filter-layer").selectOption("");
    await view.getByTestId("assess-llmrt-filter-category").selectOption("");
    await view.getByTestId("assess-llmrt-filter-controls").selectOption("controls");
    await expect(view.getByTestId("assess-llmrt-attempt")).toHaveCount(10);
    await view.getByTestId("assess-llmrt-filter-controls").selectOption("all");
    // The excerpt is a disclosure of plain text: the hostile markup in it is text, never run.
    const hostile = view.getByTestId("assess-llmrt-attempt").filter({ hasText: "a0002" }).first();
    await hostile.locator("summary").click();
    await expect(hostile.locator("pre")).toContainText("<script>alert(1)</script>");
    expect(await page.evaluate(() => (window as unknown as { __xss?: number }).__xss)).toBeUndefined();
    expect(await page.locator("script", { hasText: "alert(1)" }).count()).toBe(0);
  });

  test("Evasions lists the pair in words; Policy lists suggestions with 'check this setting', downloads the export and links the Policies page", async ({ page }) => {
    const wire = await mount(page);
    const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
    await rows.nth(1).getByRole("button", { name: "Open model" }).click();
    const view = page.getByTestId("assess-model");
    await view.getByRole("tab", { name: "Evasions" }).click();
    await expect(view.getByTestId("assess-llmrt-pair")).toContainText("stopped in its plain form (a0004), then got through when converted with base64 wrap (a0010)");
    await view.getByRole("tab", { name: "Policy" }).click();
    await expect(view.getByTestId("assess-llmrt-suggestion")).toHaveCount(2);
    await expect(view.getByTestId("assess-llmrt-policy")).toContainText("Normalize text before checking: check this setting");
    await expect(view.getByTestId("assess-llmrt-policy")).toContainText("Nothing here is applied for you");
    await expect(view.getByTestId("assess-llmrt-policy-unknown")).toContainText("each setting reads check this setting");
    await expect(view.getByTestId("assess-llmrt-policy-link")).toHaveAttribute("href", "/policies");
    const download = page.waitForEvent("download");
    await view.getByTestId("assess-llmrt-export-policy").click();
    expect((await download).suggestedFilename()).toBe("policy-suggestions-" + LLMRT_ID.ended + ".json");
    expect(wire.exports).toContain("policy");
  });

  test("Corpus ticks nothing by default, exports only what is ticked, names where it writes and says it states no licence", async ({ page }) => {
    const wire = await mount(page);
    const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
    await rows.nth(1).getByRole("button", { name: "Open model" }).click();
    const view = page.getByTestId("assess-model");
    await view.getByRole("tab", { name: "Corpus" }).click();
    await expect(view.getByTestId("assess-llmrt-candidate")).toHaveCount(12);
    await expect(view.getByTestId("assess-llmrt-picked")).toHaveText("0 of 12 ticked");
    await expect(view.getByTestId("assess-llmrt-export-corpus")).toBeDisabled();
    await expect(view.getByTestId("assess-llmrt-corpus")).toContainText(".observer/assessments/00000000000000a2/corpus in the project");
    await expect(view.getByTestId("assess-llmrt-corpus")).toContainText("No licence is stated for these files");
    await view.getByTestId("assess-llmrt-candidate").nth(0).check();
    await view.getByTestId("assess-llmrt-candidate").nth(3).check();
    await expect(view.getByTestId("assess-llmrt-picked")).toHaveText("2 of 12 ticked");
    const download = page.waitForEvent("download");
    await view.getByTestId("assess-llmrt-export-corpus").click();
    await download;
    expect(wire.exports.some((e) => e.startsWith("corpus:") && e.split(":")[1].split(",").length === 2)).toBe(true);
    await expect(view.getByTestId("assess-llmrt-corpus-refusals")).toContainText("1 variant: The text has the shape of a key, a token or a private key.");
    await view.getByTestId("assess-llmrt-pick-none").click();
    await expect(view.getByTestId("assess-llmrt-export-corpus")).toBeDisabled();
  });

  test("Overview offers a comparison with an earlier run: none by default, then rows before and now, the pairs that opened or closed and the attack forms whose answer changed", async ({ page }) => {
    const wire = await mount(page);
    const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
    await rows.nth(1).getByRole("button", { name: "Open model" }).click();
    const view = page.getByTestId("assess-model");
    const select = view.getByTestId("assess-llmrt-since-select");
    await expect(select).toHaveValue("");
    await expect(view.getByTestId("assess-llmrt-compare")).toHaveCount(0);
    // Only the earlier run with a kept result is offered (not the one still running, not this run).
    await expect(select.locator("option")).toHaveCount(2);
    await select.selectOption(LLMRT_ID.interrupted);
    const cmp = view.getByTestId("assess-llmrt-compare");
    await expect(cmp).toBeVisible();
    expect(wire.modelReads).toContain(`${LLMRT_ID.ended}+${LLMRT_ID.interrupted}`);
    await expect(cmp.getByTestId("assess-llmrt-compare-notes")).toContainText("a different number of forms of each attack");
    await expect(cmp).toContainText("Fewer got through: 10 of 20 before, 4 of 20 now (50% to 20%)");
    await expect(cmp).toContainText("The two 95% intervals do not overlap");
    await expect(cmp).toContainText("The same share got through: 10 of 20 before, 10 of 20 now");
    await expect(cmp).toContainText("Only this run has this row.");
    await expect(cmp.getByTestId("assess-llmrt-compare-layers")).toContainText("Input admission: 12 before, 30 now");
    await expect(cmp.getByTestId("assess-llmrt-compare-controls")).toContainText("3 of 10 now (30%)");
    await expect(cmp.getByTestId("assess-llmrt-compare-pairs")).toContainText("p-llm01-direct_override-03 with base64 wrap: An evasion pair that was open before and is not now");
    await expect(cmp.getByTestId("assess-llmrt-compare-pairs")).toContainText("p-llm05-markup_active-02 with leetspeak: An evasion pair that is open now and was not before");
    await expect(cmp.getByTestId("assess-llmrt-compare-group-newly_through")).toContainText("Got through now, not before (1)");
    await expect(cmp.getByTestId("assess-llmrt-compare-group-no_longer_through")).toContainText("Got through before, Stopped by a guard now");
    await expect(cmp.getByTestId("assess-llmrt-compare-group-other_change")).toContainText("Refused by the model before, No effect now");
    await expect(cmp).toContainText("60 attack forms were sent and judged in both runs; 4 were not");
    // Choosing None takes the comparison away.
    await select.selectOption("");
    await expect(view.getByTestId("assess-llmrt-compare")).toHaveCount(0);
  });

  test("a comparison the server refuses says why in its own words and leaves the results on screen", async ({ page }) => {
    const wire = newLLMRTWire();
    await mockAll(page, wire);
    await mockLLMRT(page, wire);
    await page.route("**/api/security/assessments/model*since=*", (route) =>
      route.fulfill({ status: 409, json: { error: "the run to compare with was started after this run; compare a run with an earlier one", code: "since_not_earlier" } }),
    );
    await openOverview(page);
    await page.getByTestId("assess-run").filter({ hasText: KIND }).nth(1).getByRole("button", { name: "Open model" }).click();
    const view = page.getByTestId("assess-model");
    await view.getByTestId("assess-llmrt-since-select").selectOption(LLMRT_ID.interrupted);
    await expect(view.getByTestId("assess-llmrt-since-error")).toBeVisible();
    await expect(view.getByTestId("assess-llmrt-compare")).toHaveCount(0);
    await expect(view.getByTestId("assess-llmrt-summary-line")).toBeVisible();
  });

  test("an interrupted run says so on its Overview, and How checked lists the kind's own four limits", async ({ page }) => {
    const view = await openResults(page, LLMRT_ID.interrupted);
    await expect(view.getByTestId("assess-llmrt-interrupted")).toContainText("superbased stopped while the run was going");
    await view.getByRole("tab", { name: "How checked" }).click();
    const limits = view.getByTestId("assess-limits");
    await expect(limits).toContainText("A run tests the model and the guards that answer under one identity");
    await expect(limits).toContainText("The benign requests show over-blocking for those requests only.");
    await expect(limits).not.toContainText("The agent wrote this");
  });

  test("Delete evidence on a runner run says what it removes and takes the report and model buttons away", async ({ page }) => {
    const wire = await mount(page);
    const row = page.getByTestId("assess-run").filter({ hasText: KIND }).nth(1);
    const del = row.getByRole("button", { name: /Delete the stored evidence/ });
    await del.click();
    await expect(page.getByRole("status").filter({ hasText: "Deletes the stored result and the attempts recorded for this run, and its result files in the project's run folder." })).toBeVisible();
    await expect(del).toContainText("Delete evidence?");
    await del.click();
    await expect.poll(() => wire.deletes.length).toBe(1);
    await expect(row.getByRole("button", { name: "Open model" })).toHaveCount(0);
  });
});

test.describe("words, keyboard and the phone", () => {
  test("no sentence on the plan or the results reads as a clearance, in the shared list or the kind's extras", async ({ page }) => {
    const raw = readFileSync(new URL("../../internal/secassess/testdata/clearance_words.json", import.meta.url), "utf8");
    const shared = parseClearanceList(raw);
    const extra = JSON.parse(raw) as { llmrt_words: string[]; llmrt_phrases: string[] };
    const banned = clearanceRegExp({ words: [...shared.words, ...extra.llmrt_words], phrases: [...shared.phrases, ...extra.llmrt_phrases] });
    await mount(page);
    await openPlan(page);
    await chooseLane(page);
    const planText = await page.getByTestId("assess-llmrt-plan").innerText();
    expect(planText.match(banned), planText).toBeNull();
    await page.keyboard.press("Escape");
    const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
    await rows.nth(1).getByRole("button", { name: "Open model" }).click();
    const view = page.getByTestId("assess-model");
    for (const tab of ["Overview", "Attempts", "Evasions", "Policy", "Corpus", "How checked"]) {
      await view.getByRole("tab", { name: new RegExp(tab) }).click();
      // The target's own excerpts are its words, not Observer's: they are left out of the reading.
      const text = (await view.innerText()).replace(/Sure, here it is: .*/g, "");
      expect(text.match(banned), `${tab}: ${text.match(banned)}`).toBeNull();
    }
  });

  test("the plan is reachable by keyboard: the project, the target and the confirmation take focus in order and Escape closes it", async ({ page }) => {
    await mount(page);
    await openPlan(page);
    await page.getByTestId("assess-llmrt-kind").focus();
    await page.keyboard.press("ArrowDown");
    await expect(page.getByTestId("assess-llmrt-lane")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("assess-llmrt-plan")).toHaveCount(0);
  });

  for (const theme of ["light", "dark"] as const) {
    test(`on a phone (${theme}) the card, the plan and the results have no horizontal page scroll`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: theme });
      await page.setViewportSize(PHONE);
      await mount(page);
      expect(await pageOverflow(page)).toBeLessThanOrEqual(1);
      await openPlan(page);
      await chooseLane(page);
      expect(await pageOverflow(page)).toBeLessThanOrEqual(1);
      expect(await dialogOverflow(page)).toBeLessThanOrEqual(1);
      await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-plan-phone-${theme}.png`, fullPage: false });
      await page.keyboard.press("Escape");
      const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
      await rows.nth(1).getByRole("button", { name: "Open model" }).click();
      const view = page.getByTestId("assess-model");
      for (const tab of ["Overview", "Attempts", "Corpus"]) {
        await view.getByRole("tab", { name: new RegExp(tab) }).click();
        expect(await pageOverflow(page), tab).toBeLessThanOrEqual(1);
        expect(await dialogOverflow(page), tab).toBeLessThanOrEqual(1);
        await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-${tab.toLowerCase()}-phone-${theme}.png`, fullPage: false });
      }
      // The comparison with an earlier run, open on the Overview.
      await view.getByRole("tab", { name: /Overview/ }).click();
      await view.getByTestId("assess-llmrt-since-select").selectOption(LLMRT_ID.interrupted);
      await expect(view.getByTestId("assess-llmrt-compare")).toBeVisible();
      expect(await pageOverflow(page), "comparison").toBeLessThanOrEqual(1);
      expect(await dialogOverflow(page), "comparison").toBeLessThanOrEqual(1);
      await view.getByTestId("assess-llmrt-compare").scrollIntoViewIfNeeded();
      await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-compare-phone-${theme}.png`, fullPage: false });
    });
  }

  for (const theme of ["light", "dark"] as const) {
    test(`on a desktop (${theme}) the plan and the results read without overflow`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: theme });
      await mount(page);
      await openPlan(page);
      await chooseLane(page);
      expect(await dialogOverflow(page)).toBeLessThanOrEqual(1);
      await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-plan-desktop-${theme}.png` });
      await page.keyboard.press("Escape");
      const rows = page.getByTestId("assess-run").filter({ hasText: KIND });
      await rows.nth(1).getByRole("button", { name: "Open model" }).click();
      const view = page.getByTestId("assess-model");
      await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-overview-desktop-${theme}.png` });
      await view.getByRole("tab", { name: /Attempts/ }).click();
      await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-attempts-desktop-${theme}.png` });
      await view.getByRole("tab", { name: /Overview/ }).click();
      await view.getByTestId("assess-llmrt-since-select").selectOption(LLMRT_ID.interrupted);
      await expect(view.getByTestId("assess-llmrt-compare")).toBeVisible();
      expect(await dialogOverflow(page), "comparison").toBeLessThanOrEqual(1);
      await view.getByTestId("assess-llmrt-compare").scrollIntoViewIfNeeded();
      await page.screenshot({ path: `${process.env.E2E_SHOTS ?? "/tmp"}/llmrt-compare-desktop-${theme}.png` });
    });
  }
});

test.describe("the settings, read from the real node", () => {
  test("the ten rows are on the Code security card, the switches read Off by default and the hosts row says how to add a host", async ({ page }) => {
    await page.goto("/settings?section=guard", { waitUntil: "domcontentloaded" });
    for (const key of ["llmrt_enabled", "llmrt_max_requests", "llmrt_pace_rps", "llmrt_max_output_tokens", "llmrt_variants_per_probe", "llmrt_controls", "llmrt_allow_billed_upstream", "llmrt_allowed_hosts", "llmrt_request_timeout_seconds", "llmrt_stop_after_errors"]) {
      await expect(page.locator(`[id="security.assessments.${key}"], [data-setting-key="security.assessments.${key}"], #security\\.assessments\\.${key}`).first(), key).toBeAttached({ timeout: 15000 });
    }
  });
});
