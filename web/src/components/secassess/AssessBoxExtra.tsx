import { useEffect, useId, useRef } from "react";
import { Button, Input, Select } from "@/components/primitives";
import {
  BOX_EXTRA_HOSTS_SETTING,
  boxAppPrefill,
  boxExtraHostsWords,
  boxFetchWords,
  boxProfilesMissing,
  boxReviewChoices,
  boxReviewProfileOffer,
  boxReviewProvider,
  boxRunReachWords,
  boxRunsCode,
  type BoxAppSuggestion,
  type BoxForm,
  type BoxPlan,
} from "@/lib/secAssessBox";
import { AssessSettingLink } from "./AssessSettingLink";
import { SubHeading } from "./modelParts";

// AssessBoxExtra is the box assessment plan's parts that go beyond the scan box (lane
// P4-BOXASSESS, the fork's run box, repository fetch, extra hosts and model review
// ported onto the plan): where the files come from, the inputs and ticks of the steps
// that run the project's code, the model review's provider and model, the extra hosts
// and the saved profiles the extra boxes are made from. Each part only shows what the
// server's plan said and takes what the person typed; the rules are the server's
// (B1 to B16), and every box here is read back before a file goes in and is covered by
// the same consent as the scan box.

/** The form's setter, as AssessBoxPlan passes it (it clears the ticked confirmation). */
export type BoxFormSetter = (next: Partial<BoxForm>) => void;

/** BoxSourceSection is where the files come from: the project's folder on this machine, or a repository at one commit that a separate box fetches. */
export function BoxSourceSection({ box, form, set }: { box: BoxPlan; form: BoxForm; set: BoxFormSetter }) {
  const repo = form.source === "repo";
  const allowed = box.remote_clone_allowed === true;
  return (
    <section className="space-y-1.5" aria-labelledby="box-source" data-testid="assess-box-source">
      <h3 id="box-source" className="m-0 text-[12px] font-medium text-fg-2">
        Files
      </h3>
      <label className="flex cursor-pointer items-start gap-2 text-fg-1">
        <input type="radio" name="box-source" className="mt-0.5" checked={!repo} onChange={() => set({ source: "folder" })} data-testid="assess-box-source-folder" />
        <span>The project&apos;s folder on this machine</span>
      </label>
      <label className={`flex items-start gap-2 text-fg-1 ${allowed ? "cursor-pointer" : "cursor-not-allowed opacity-70"}`}>
        <input type="radio" name="box-source" className="mt-0.5" checked={repo} disabled={!allowed} onChange={() => set({ source: "repo" })} data-testid="assess-box-source-repo" />
        <span>A repository at one commit</span>
      </label>
      {!allowed && (
        <p className="m-0 pl-6 text-[11.5px] text-fg-3" data-testid="assess-box-repo-off">
          Fetching a repository into a box is off. Turn on remote clone and list the git host under Terminals, Settings, Sandbox isolation to use it.
        </p>
      )}
      {repo && (
        <div className="space-y-2 pl-6">
          <div className="grid gap-2 sm:grid-cols-2">
            <Input
              label="Repository address"
              mono
              value={form.repoUrl ?? ""}
              placeholder="https://github.com/owner/repo"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => set({ repoUrl: e.target.value })}
              data-testid="assess-box-repo-url"
            />
            <Input
              label="Full commit (40 characters)"
              mono
              value={form.commit ?? ""}
              placeholder="0123456789abcdef0123456789abcdef01234567"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => set({ commit: e.target.value })}
              data-testid="assess-box-commit"
            />
          </div>
          <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-box-fetch-words">
            {boxFetchWords(box)}
          </p>
        </div>
      )}
    </section>
  );
}

/** BoxRunInputs are the command of the tests step, the app the app scan starts, and the ticks that the project's code runs in a second box. */
export function BoxRunInputs({ box, steps, form, set }: { box: BoxPlan; steps: readonly string[]; form: BoxForm; set: BoxFormSetter }) {
  const tests = steps.includes("tests");
  const dast = steps.includes("dast");
  // The plan's guess fills the app scan's fields the person has not typed in; a field they typed in is left alone.
  const applied = useRef<BoxAppSuggestion | undefined>(undefined);
  const guess = box.app;
  useEffect(() => {
    if (!dast) return;
    const next = boxAppPrefill(form, guess, applied.current);
    applied.current = guess;
    if (next) set(next);
  }, [dast, guess?.start, guess?.port]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!tests && !dast) return null;
  return (
    <section className="space-y-2" data-testid="assess-box-run-inputs">
      {tests && (
        <Input
          label="Test command"
          mono
          value={form.testCommand ?? ""}
          placeholder="npm ci && npm test"
          help="One line, run in the run box from the project's folder. What it prints is kept as evidence of what it printed, not as a result."
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => set({ testCommand: e.target.value })}
          data-testid="assess-box-test-command"
        />
      )}
      {dast && (
        <div className="grid gap-2 sm:grid-cols-2">
          <Input label="Command that starts the app" mono value={form.appStart ?? ""} placeholder="python3 app.py" autoComplete="off" spellCheck={false} onChange={(e) => set({ appStart: e.target.value })} data-testid="assess-box-app-start" />
          <Input label="Port it listens on" mono value={form.appPort ?? ""} placeholder="8000" inputMode="numeric" autoComplete="off" onChange={(e) => set({ appPort: e.target.value })} data-testid="assess-box-app-port" />
          <Input label="Path to start from (optional)" mono value={form.appPath ?? ""} placeholder="/" autoComplete="off" spellCheck={false} onChange={(e) => set({ appPath: e.target.value })} data-testid="assess-box-app-path" />
          {guess?.from && (
            <p className="m-0 text-[11.5px] text-fg-3 sm:col-span-2" data-testid="assess-box-app-from">
              Filled in from {guess.from}. Change either field if the app starts another way.
            </p>
          )}
        </div>
      )}
      {boxRunsCode(steps) && (
        <div className="space-y-2" data-testid="assess-box-code-ticks">
          <label className="flex min-w-0 cursor-pointer items-start gap-2 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-2">
            <input type="checkbox" className="mt-0.5" checked={form.runConfirm === true} onChange={(e) => set({ runConfirm: e.target.checked })} data-testid="assess-box-run-confirm" />
            <span className="min-w-0 text-fg-1">
              The project&apos;s own code will run in a second box that reaches only the hosts named below. I understand that code which runs can print anything, so what it says is evidence and not a result.
            </span>
          </label>
          <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-box-run-reach">
            {boxRunReachWords(box)}
          </p>
          {dast && (
            <label className="flex min-w-0 cursor-pointer items-start gap-2 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-2">
              <input type="checkbox" className="mt-0.5" checked={form.dastAccept === true} onChange={(e) => set({ dastAccept: e.target.checked })} data-testid="assess-box-dast-accept" />
              <span className="min-w-0 text-fg-1">I accept an active scan of the app inside that box. It never leaves the box.</span>
            </label>
          )}
        </div>
      )}
    </section>
  );
}

/**
 * BoxReviewSection is the model review's part of the plan: the provider and model, where the key stands, what is sent and what it costs, and the tick that
 * the selected files go to the provider. The key's value is never shown or typed here: it lives in a secret on the sandbox bound to the provider's host,
 * and the review box sees only a placeholder for it.
 */
export function BoxReviewSection({
  box,
  form,
  set,
  offering,
  onOffer,
  offerWords,
}: {
  box: BoxPlan;
  form: BoxForm;
  set: BoxFormSetter;
  offering: boolean;
  onOffer: (provider: string) => void;
  offerWords: string;
}) {
  const listId = useId();
  const picked = boxReviewProvider(box, form);
  const offer = boxReviewProfileOffer(box, { reviewProvider: form.reviewProvider, steps: ["review"] });
  const choices = boxReviewChoices(box);
  const review = box.review;
  return (
    <section className="space-y-2 rounded-2 border border-line-1 px-3 py-2.5" data-testid="assess-box-review">
      <SubHeading>Model review</SubHeading>
      <p className="m-0 text-fg-2" data-testid="assess-box-review-words">
        A model you choose reads a bounded selection of the files in a separate box and writes a review. The review is the model&apos;s opinion: it is labelled that way in the report, kept apart from the scanners&apos; findings, and it closes nothing.
      </p>
      <div className="grid gap-2 sm:grid-cols-2">
        <Select label="Provider" value={form.reviewProvider ?? ""} onChange={(e) => set({ reviewProvider: e.target.value })} data-testid="assess-box-review-provider">
          <option value="">Choose a provider</option>
          {choices.map((p) => (
            <option key={p.id} value={p.id}>
              {p.title}
            </option>
          ))}
        </Select>
        <Input
          label="Model"
          mono
          list={listId}
          value={form.reviewModel ?? ""}
          placeholder={picked?.models[0]?.id ?? "the provider's model id"}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => set({ reviewModel: e.target.value })}
          data-testid="assess-box-review-model"
        />
        <datalist id={listId}>
          {(picked?.models ?? []).map((m) => (
            <option key={m.id} value={m.id}>
              {m.label}
            </option>
          ))}
        </datalist>
      </div>
      {picked && (
        <p className={`m-0 text-[11.5px] ${picked.key === "ready" ? "text-fg-3" : "text-warn"}`} data-testid="assess-box-review-key">
          {picked.key_words}
        </p>
      )}
      {offer && (
        <div className="space-y-1">
          <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-box-review-profile">
            {`The review profile ${offer.profile.name} is not on the sandbox yet. It links ${offer.secret ?? "the key"} and reaches only ${offer.host}. Linking a key is your action: this makes the profile; it does not read the key.`}
          </p>
          <Button size="sm" variant="secondary" loading={offering} onClick={() => onOffer(offer.id)} data-testid="assess-box-review-offer">
            Create the review profile
          </Button>
        </div>
      )}
      {offerWords && (
        <p className="m-0 text-fg-2" data-testid="assess-box-review-offer-words">
          {offerWords}
        </p>
      )}
      {review?.model && review.words && (
        <p className="m-0 text-fg-2" data-testid="assess-box-review-sends">
          {review.words}
        </p>
      )}
      {review?.model && review.cost_words && (
        <p className="m-0 text-fg-1" data-testid="assess-box-review-cost">
          {review.cost_words}
        </p>
      )}
      <label className="flex min-w-0 cursor-pointer items-start gap-2 rounded-2 border border-warn/40 bg-warn/10 px-2.5 py-2">
        <input type="checkbox" className="mt-0.5" checked={form.reviewConfirm === true} onChange={(e) => set({ reviewConfirm: e.target.checked })} data-testid="assess-box-review-confirm" />
        <span className="min-w-0 text-fg-1">
          {picked
            ? `The selected files, with secret-shaped values replaced and files the detectors flag held back, will be sent to ${picked.host} using my key for it. I understand that provider will see them.`
            : "The selected files will be sent to the provider I choose, using my key for it. I understand that provider will see them."}
        </span>
      </label>
      {review && review.limits.length > 0 && (
        <ul className="m-0 list-disc space-y-0.5 pl-5 text-[11.5px] text-fg-3" data-testid="assess-box-review-limits">
          {review.limits.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** BoxHostsSection says which extra hosts the run's boxes may reach and why, and lets the person switch them off for this run. */
export function BoxHostsSection({ box, form, set, offering, onOffer, offerWords }: { box: BoxPlan; form: BoxForm; set: BoxFormSetter; offering: boolean; onOffer: () => void; offerWords: string }) {
  const hosts = box.extra_hosts;
  const bySetting = hosts?.off_by_setting === true;
  const words = boxExtraHostsWords(box);
  const missingProfiles = boxProfilesMissing(box).length > 0;
  return (
    <section className="space-y-1.5" data-testid="assess-box-extra-hosts">
      <SubHeading>Extra hosts</SubHeading>
      {words && (
        <p className="m-0 text-fg-1" data-testid="assess-box-extra-hosts-words">
          {words}
        </p>
      )}
      <label className={`flex items-start gap-2 text-fg-1 ${bySetting ? "cursor-not-allowed opacity-70" : "cursor-pointer"}`}>
        <input type="checkbox" className="mt-0.5" checked={form.noExtraHosts !== true && !bySetting} disabled={bySetting} onChange={(e) => set({ noExtraHosts: !e.target.checked })} data-testid="assess-box-extra-hosts-on" />
        <span>
          {"Let the boxes reach the extra hosts where they apply. "}
          <span className="text-fg-3">
            proxy.golang.org and sum.golang.org for a Go project&apos;s tests, gitlab.com or bitbucket.org to fetch a repository from there. Untick to give every box only its strict list for this run; a step that needs one of them then says so and does not run.
          </span>
        </span>
      </label>
      {bySetting && (
        <p className="m-0 flex flex-wrap items-center gap-x-2 text-[11.5px] text-fg-3" data-testid="assess-box-extra-hosts-setting">
          <span>Switched off for every run in Settings.</span>
          <AssessSettingLink settingKey={BOX_EXTRA_HOSTS_SETTING} />
        </p>
      )}
      {(hosts?.missing?.length ?? 0) > 0 && box.can_offer_profiles === true && !missingProfiles && (
        <Button size="sm" variant="secondary" loading={offering} onClick={onOffer} data-testid="assess-box-offer-hosts">
          Add the extra hosts to the profiles
        </Button>
      )}
      {offerWords && !missingProfiles && (
        <p className="m-0 text-fg-2" data-testid="assess-box-offer-hosts-words">
          {offerWords}
        </p>
      )}
    </section>
  );
}

/** BoxProfilesSection lists the saved profiles this plan's extra boxes need that are not on the sandbox yet, and offers to create them (a person's action). */
export function BoxProfilesSection({ box, offering, onOffer, offerWords }: { box: BoxPlan; offering: boolean; onOffer: () => void; offerWords: string }) {
  const missing = boxProfilesMissing(box);
  if (missing.length === 0) return null;
  return (
    <section className="space-y-1.5" data-testid="assess-box-profiles">
      <SubHeading>Profiles on the sandbox</SubHeading>
      {missing.map((p) => (
        <p key={p.name} className="m-0 text-fg-2">{`${p.name}: ${p.words}`}</p>
      ))}
      {box.can_offer_profiles === true && (
        <Button size="sm" variant="secondary" loading={offering} onClick={onOffer} data-testid="assess-box-offer">
          Create the missing profiles
        </Button>
      )}
      {offerWords && (
        <p className="m-0 text-fg-2" data-testid="assess-box-offer-words">
          {offerWords}
        </p>
      )}
    </section>
  );
}

/** BoxMinutesLine says the box lifetime summed over every box of the run, and today's use of the sandbox's limit when it has one. */
export function BoxMinutesLine({ box }: { box: BoxPlan }) {
  if (!box.minutes) return null;
  const daily = box.daily_minutes && box.daily_minutes > 0 ? `; today ${box.used_minutes ?? 0} of ${box.daily_minutes} are used` : "";
  return (
    <p className="m-0 text-fg-3" data-testid="assess-box-minutes">
      {`At most ${box.minutes} box minutes in all${daily}.`}
    </p>
  );
}
