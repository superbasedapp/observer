import { useState } from "react";
import { Button, Pill } from "@/components/primitives";
import { apiCache, useApi } from "@/lib/useApi";
import { apiReason, fetchJSON, localConfirmHeaders } from "@/lib/api";
import {
  DUE_BETA,
  DUE_HELD_WORDS,
  DUE_OFF_HINT,
  DUE_OFF_LABEL,
  DUE_ON_LABEL,
  DUE_PATH,
  DUE_REMINDER_PATH,
  DUE_SHOW_LABEL,
  dueAssessmentsHref,
  dueBetaWords,
  dueChipWords,
  dueDueProjects,
  dueFixKey,
  dueHeading,
  dueHeld,
  dueLaterHint,
  dueLaterLabel,
  dueNoticeOf,
  dueOverviewParts,
  duePrepareWords,
  dueQuietOf,
  dueRemindDays,
  dueReminderBody,
  type DueAction,
  type DueList,
  type DueProject,
} from "@/lib/secAssessDue";
import { assessRefusalCode } from "@/lib/secAssess";
import { fixKeyOf, fixRowOf } from "@/lib/secAssessFixes";
import { AssessReasonFix, FixLink, type FixButtons } from "./AssessReasonFix";
import { AssessSettingLink } from "./AssessSettingLink";

// AssessDue is the "Due" reminder for repeat pen tests (the security gap closure
// plan, lane A8, beta): the chip and its reason on the Assessments tab, the one
// reminder line on the Overview page and the list of what is hidden in Settings.
// The server works the state out on every read; the words come from
// lib/secAssessDue.ts and the answers to "why can I not see it" from the table
// of fixes (lib/secAssessFixes.ts, the due_ rows).
//
// Each place carries the same three things beside a Due project: a link to the
// ready plan (the normal start form with the last pen test's addresses, names
// and start choices filled in; a person presses Start there, Observer starts
// nothing), "Remind me later" (hides it for a stated number of days) and "Turn
// off" for the project (undone from the same place and from Settings). The
// beta mark and the one sentence on what has not been tested yet are on the
// chip and on the Overview line, never only in a tooltip.

/** What a change to the reminder is doing, or said: nothing, busy on one project, held for a person, or refused with a table row. */
type ChangeState = { busy: string; held: string; err: { hash: string; text: string; fix: string } | null };

const QUIET: ChangeState = { busy: "", held: "", err: null };

/** useDueChange is the one write path of the three places: POST the action as a person's own click, then read the list again. */
function useDueChange() {
  const [state, setState] = useState<ChangeState>(QUIET);
  async function change(project: string, action: DueAction) {
    setState({ busy: `${project}:${action}`, held: "", err: null });
    try {
      const answer = await fetchJSON<unknown>(DUE_REMINDER_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: JSON.stringify(dueReminderBody(project, action)),
      });
      // A change an agent asked for is held until a person confirms it: nothing changed, and the screen says so.
      if (dueHeld(answer)) {
        setState({ busy: "", held: project, err: null });
        return;
      }
      apiCache.invalidate(DUE_PATH);
      setState(QUIET);
    } catch (e) {
      const code = assessRefusalCode(e);
      const fix = fixRowOf(fixKeyOf("due", code)) ? fixKeyOf("due", code) : "";
      setState({ busy: "", held: "", err: { hash: project, text: apiReason(e), fix } });
    }
  }
  return { state, change };
}

/** DueBeta is the beta mark and, beside it, the one sentence on what has not been tested yet. */
export function DueBeta({ words }: { words: string }) {
  return (
    <span className="inline-flex flex-wrap items-baseline gap-x-2" data-testid="assess-due-beta">
      <span data-testid="assess-due-beta-mark">
        <Pill variant="warn" case="none">
          {DUE_BETA}
        </Pill>
      </span>
      <span className="text-[11.5px] text-fg-3" data-testid="assess-due-beta-words">
        {words}
      </span>
    </span>
  );
}

/** DueChange is what a change said back: held for a person, or refused with the row that says what to do. */
function DueChangeNote({ project, state }: { project: string; state: ChangeState }) {
  if (state.held === project) {
    return (
      <div data-testid="assess-due-held">
        <p className="m-0 text-[11.5px] text-warn">{DUE_HELD_WORDS}</p>
        <AssessReasonFix fix="due_confirm_required" />
      </div>
    );
  }
  if (state.err && state.err.hash === project) {
    return (
      <div data-testid="assess-due-err">
        <p role="alert" className="m-0 text-[11.5px] text-danger">
          {state.err.text}
        </p>
        {state.err.fix && <AssessReasonFix fix={state.err.fix} />}
      </div>
    );
  }
  return null;
}

/** The two choices every Due project carries beside its link, each with what it does in words under the buttons. */
function DueChoices({
  project,
  days,
  state,
  onChange,
}: {
  project: DueProject;
  days: number;
  state: ChangeState;
  onChange: (hash: string, a: DueAction) => void;
}) {
  const busy = state.busy;
  return (
    <div className="space-y-1" data-testid="assess-due-choices">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" loading={busy === `${project.hash}:later`} disabled={busy !== ""} onClick={() => onChange(project.hash, "later")} data-testid="assess-due-later">
          {dueLaterLabel()}
        </Button>
        <Button size="sm" variant="ghost" loading={busy === `${project.hash}:off`} disabled={busy !== ""} onClick={() => onChange(project.hash, "off")} data-testid="assess-due-off">
          {DUE_OFF_LABEL}
        </Button>
      </div>
      <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-due-later-hint">
        {dueLaterHint(days)}
      </p>
      <p className="m-0 text-[11.5px] text-fg-3" data-testid="assess-due-off-hint">
        {DUE_OFF_HINT}
      </p>
      <AssessSettingLink settingKey="security.assessments.due_after_days" className="text-[11.5px] text-accent hover:underline" />
    </div>
  );
}

/** DuePlanLink is the link to the project's ready plan: the Assessments tab opens the start form on it. A project whose folder is not on this machine has no plan to fill in, and says so with the row that says what to do. */
function DuePlanLink({ project }: { project: DueProject }) {
  if (!project.on_disk) {
    return (
      <div data-testid="assess-due-plan-gone">
        <AssessReasonFix fix="due_folder_gone" buttons={{}} />
      </div>
    );
  }
  // A project with no pen test yet has nothing to repeat: the words do not say "the same plan".
  const words = duePrepareWords(project);
  return (
    <div className="space-y-0.5">
      <FixLink href={dueAssessmentsHref(project.hash)} label={words.label} testId="assess-due-plan-link" extra={{ "data-project": project.hash }} />
      <p className="m-0 text-[11.5px] text-fg-3">{words.hint}</p>
    </div>
  );
}

/**
 * DueProjectRow is one Due project on the Assessments tab: the chip with its
 * reason and the beta mark, the sentence, the link to the ready plan, and the
 * two choices. A project that is Due by days while the release check could not
 * run says the release half was not checked, with the row that fixes it.
 */
export function DueProjectRow({ project, list, state, onChange, buttons }: { project: DueProject; list: DueList; state: ChangeState; onChange: (hash: string, a: DueAction) => void; buttons?: FixButtons }) {
  const v = project.verdict;
  return (
    <li className="space-y-1.5 border-b border-line-1 py-2.5 last:border-b-0" data-testid="assess-due-project" data-project={project.hash}>
      <div className="flex flex-wrap items-center gap-2">
        <span data-testid="assess-due-chip">
          <Pill variant="warn" case="none">
            {dueChipWords(project)}
          </Pill>
        </span>
        <span className="font-medium text-fg-1" data-testid="assess-due-name">
          {project.name}
        </span>
      </div>
      <DueBeta words={dueBetaWords(list)} />
      <p className="m-0 text-[12px] text-fg-2" data-testid="assess-due-words">
        {v.words}
      </p>
      {v.release_check && (
        <div data-testid="assess-due-release-unchecked">
          <p className="m-0 text-[11.5px] text-warn">{v.release_words}</p>
          {dueFixKey(v.release_check) && <AssessReasonFix fix={dueFixKey(v.release_check)} buttons={buttons} />}
        </div>
      )}
      <DuePlanLink project={project} />
      <DueChoices project={project} days={dueRemindDays(list)} state={state} onChange={onChange} />
      <DueChangeNote project={project.hash} state={state} />
    </li>
  );
}

/** DueQuietLine is the line a hidden, unchecked or switched-off project gets, with the undo that fits it and the row that says what to do. A line that has its own undo button (hidden, turned off) says it once: the line, the one button and, when the row has one, the link to the setting; the row's own sentence and button would say the same again. */
export function DueQuietLine({ project, state, onChange, onCheckAgain }: { project: DueProject; state: ChangeState; onChange: (hash: string, a: DueAction) => void; onCheckAgain: () => void }) {
  const q = dueQuietOf(project);
  if (!q) return null;
  // The undo of a hidden or turned-off line is the one button below the sentence, so the row's own copy of it is not given.
  const buttons: FixButtons = { recheck: { run: onCheckAgain } };
  return (
    <li className="space-y-1 py-1.5" data-testid="assess-due-quiet" data-state={q.state} data-project={project.hash}>
      <p className="m-0 text-[12px] text-fg-2">{q.text}</p>
      {q.undo && (
        <Button size="sm" variant="secondary" loading={state.busy === `${project.hash}:${q.undo}`} disabled={state.busy !== ""} onClick={() => onChange(project.hash, q.undo as DueAction)} data-testid={`assess-due-undo-${q.undo}`}>
          {q.undo === "show" ? DUE_SHOW_LABEL : DUE_ON_LABEL}
        </Button>
      )}
      {q.fix && !q.undo && <AssessReasonFix fix={q.fix} buttons={buttons} />}
      {q.fix && q.undo && fixRowOf(q.fix)?.actions.some((a) => a.kind !== "button") && <AssessReasonFix fix={q.fix} buttons={{}} compact />}
      <DueChangeNote project={project.hash} state={state} />
    </li>
  );
}

/** DueBlockView is the Due part of the Assessments tab for one answer of the server: the Due projects, then the quiet lines (hidden, not checked, switched off), then a notice when the reminder's own files could not be read. It draws nothing when there is nothing to say. */
export function DueBlockView({
  list,
  state,
  onChange,
  onCheckAgain,
  note,
  onRetryNote,
}: {
  list: DueList;
  state: ChangeState;
  onChange: (hash: string, a: DueAction) => void;
  onCheckAgain: () => void;
  /** A sentence from the screen itself (the ready plan could not be read), with its fix row. */
  note?: { text: string; fix: string } | null;
  /** What Check again does for that note: read the ready plan again. */
  onRetryNote?: () => void;
}) {
  const due = dueDueProjects(list);
  const quiet = list.projects.filter((p) => dueQuietOf(p) !== null);
  // The switched-off state is the same words for every project: one line, not one per project.
  const seenDisabled = new Set<string>();
  const quietShown = quiet.filter((p) => {
    if (p.verdict.state !== "disabled") return true;
    if (seenDisabled.has(p.verdict.code)) return false;
    seenDisabled.add(p.verdict.code);
    return true;
  });
  const notices = dueNoticeOf(list);
  if (due.length === 0 && quietShown.length === 0 && notices.length === 0 && !note) return null;
  const buttons: FixButtons = { recheck: { run: onCheckAgain } };
  return (
    <section className="space-y-1.5" aria-label="Due reminders" data-testid="assess-due">
      <h3 className="m-0 text-[12px] font-medium text-fg-2" data-testid="assess-due-heading">
        {dueHeading(list.projects)}
      </h3>
      {notices.map((n) => (
        <div key={n.text} data-testid="assess-due-notice">
          <p className="m-0 text-[11.5px] text-warn">{n.text}</p>
          {n.fix && <AssessReasonFix fix={n.fix} buttons={buttons} />}
        </div>
      ))}
      {note && (
        <div data-testid="assess-due-note">
          <p role="alert" className="m-0 text-[11.5px] text-danger">
            {note.text}
          </p>
          {note.fix && <AssessReasonFix fix={note.fix} buttons={onRetryNote ? { recheck: { run: onRetryNote } } : buttons} />}
        </div>
      )}
      {due.length > 0 && (
        <ul className="m-0 list-none p-0 text-[12.5px]" aria-label="Projects due for a pen test">
          {due.map((p) => (
            <DueProjectRow key={p.hash} project={p} list={list} state={state} onChange={onChange} buttons={buttons} />
          ))}
        </ul>
      )}
      {quietShown.length > 0 && (
        <ul className="m-0 list-none p-0 text-[12.5px]" aria-label="Reminders that are hidden or could not be checked">
          {quietShown.map((p) => (
            <DueQuietLine key={`${p.hash}-${p.verdict.code}`} project={p} state={state} onChange={onChange} onCheckAgain={onCheckAgain} />
          ))}
        </ul>
      )}
    </section>
  );
}

/** AssessDueBlock reads the list and shows the Due part of the Assessments tab. It draws nothing while the list is loading, on a daemon without the route, or when the list has nothing to say. */
export function AssessDueBlock({ note, onRetryNote }: { note?: { text: string; fix: string } | null; onRetryNote?: () => void }) {
  const list = useApi<DueList>(DUE_PATH);
  const { state, change } = useDueChange();
  if (list.notInstalled || list.status === 404) return null;
  if (list.error && !list.data) {
    // The reminder could not be worked out: said, with a way to try again, never read as "nothing is due".
    return (
      <section className="space-y-1" data-testid="assess-due-unread">
        <p role="alert" className="m-0 text-[11.5px] text-danger">{`The Due reminder could not be read: ${apiReason(list.error)}`}</p>
        <Button size="sm" variant="secondary" onClick={list.reload}>
          Check again
        </Button>
      </section>
    );
  }
  if (!list.data) return null;
  return <DueBlockView list={list.data} state={state} onChange={(h, a) => void change(h, a)} onCheckAgain={() => apiCache.invalidate(DUE_PATH)} note={note} onRetryNote={onRetryNote} />;
}

/** DueLineView is the Overview reminder line for one answer of the server: only Due projects, at most two named and "and N more", each with the link to its ready plan, the beta mark and sentence, and the two choices. It draws nothing when no project is Due. */
export function DueLineView({ list, state, onChange }: { list: DueList; state: ChangeState; onChange: (hash: string, a: DueAction) => void }) {
  const { shown, more } = dueOverviewParts(list);
  if (shown.length === 0) return null;
  // The heading reads every Due project of the list, not only the two this line names.
  const heading = dueHeading(dueDueProjects(list));
  return (
    <section className="space-y-1.5 rounded-2 border border-line-2 px-3 py-2 text-[12px]" aria-label={heading} data-testid="overview-due">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-fg-1" data-testid="overview-due-heading">
          {heading}
        </span>
        <DueBeta words={dueBetaWords(list)} />
      </div>
      <ul className="m-0 list-none space-y-2 p-0">
        {shown.map((p) => (
          <li key={p.hash} className="space-y-1" data-testid="overview-due-project" data-project={p.hash}>
            <p className="m-0 text-fg-2">
              <span className="font-medium text-fg-1">{p.name}</span>
              {": "}
              <span data-testid="overview-due-why">{dueChipWords(p)}</span>
            </p>
            <DuePlanLink project={p} />
            <DueChoices project={p} days={dueRemindDays(list)} state={state} onChange={onChange} />
            <DueChangeNote project={p.hash} state={state} />
          </li>
        ))}
      </ul>
      {more > 0 && (
        <p className="m-0 text-fg-3" data-testid="overview-due-more">
          {`and ${more} more, on the Assessments tab`}
        </p>
      )}
    </section>
  );
}

/** AssessDueLine is the Overview reminder line. It draws nothing on a daemon without the route, while the list is loading or when no project is Due. */
export function AssessDueLine() {
  const list = useApi<DueList>(DUE_PATH);
  const { state, change } = useDueChange();
  if (list.notInstalled || list.status === 404 || !list.data) return null;
  return <DueLineView list={list.data} state={state} onChange={(h, a) => void change(h, a)} />;
}

/** DueUndoView is the Settings page's list of reminders that are hidden or turned off, each with the button that undoes it, so a choice made on a chip is never a dead end. */
export function DueUndoView({ list, state, onChange }: { list: DueList; state: ChangeState; onChange: (hash: string, a: DueAction) => void }) {
  const rows = list.projects.filter((p) => p.verdict.state === "reminded" || p.verdict.state === "off" || p.remind_until || p.off);
  return (
    <div className="mt-3 space-y-1.5 border-t border-line-2 pt-3" data-testid="code-security-due">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[12px] font-semibold text-fg-1">Due reminders you hid</span>
        <DueBeta words={dueBetaWords(list)} />
      </div>
      <p className="m-0 text-fg-3">
        Remind me later hides a reminder for {dueRemindDays(list)} days, and Turn off stops it for one project. Each can be undone here. The rules themselves are the three Due rows above.
      </p>
      {rows.length === 0 ? (
        <p className="m-0 text-fg-3" data-testid="code-security-due-none">
          No reminder is hidden and none is turned off.
        </p>
      ) : (
        <ul className="m-0 list-none space-y-1.5 p-0">
          {rows.map((p) => (
            <li key={p.hash} className="space-y-1" data-testid="code-security-due-row" data-project={p.hash}>
              <p className="m-0 text-fg-2">
                <span className="font-medium text-fg-1">{p.name}</span>
                {p.off ? ": turned off for this project." : p.remind_until ? `: hidden until ${p.remind_until.slice(0, 10)}.` : "."}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                {p.remind_until && (
                  <Button size="sm" variant="secondary" loading={state.busy === `${p.hash}:show`} disabled={state.busy !== ""} onClick={() => onChange(p.hash, "show")} data-testid="code-security-due-show">
                    {DUE_SHOW_LABEL}
                  </Button>
                )}
                {p.off && (
                  <Button size="sm" variant="secondary" loading={state.busy === `${p.hash}:on`} disabled={state.busy !== ""} onClick={() => onChange(p.hash, "on")} data-testid="code-security-due-on">
                    {DUE_ON_LABEL}
                  </Button>
                )}
              </div>
              <DueChangeNote project={p.hash} state={state} />
            </li>
          ))}
        </ul>
      )}
      <AssessSettingLink settingKey="security.assessments.due_after_days" className="text-accent hover:underline" />
    </div>
  );
}

/** AssessDueUndo is the Settings list. It draws nothing on a daemon without the route, and says plainly when the reminder's files cannot be read. */
export function AssessDueUndo() {
  const list = useApi<DueList>(DUE_PATH);
  const { state, change } = useDueChange();
  if (list.notInstalled || list.status === 404) return null;
  if (!list.data) return null;
  return <DueUndoView list={list.data} state={state} onChange={(h, a) => void change(h, a)} />;
}

export type { ChangeState as DueChangeState };
export { QUIET as DUE_QUIET };
