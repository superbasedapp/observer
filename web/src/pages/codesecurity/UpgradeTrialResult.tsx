import { useState } from "react";
import { Bot, ChevronRight, FlaskConical, GitBranch, GitPullRequest, FolderInput, RefreshCw, Trash2 } from "lucide-react";
import { Button, ConfirmButton, Pill } from "@/components/primitives";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { FixActions } from "@/components/security/FixActions";
import { useApi } from "@/lib/useApi";
import { apiReason } from "@/lib/api";
import { securityPost } from "@/lib/codeSecurityExceptions";
import {
  UPGRADE_RESULT_APPLY_PATH,
  UPGRADE_RESULT_BRANCH_PATH,
  UPGRADE_RESULT_FORGET_PATH,
  UPGRADE_RESULT_FIX_CODES,
  UPGRADE_RESULT_PR_PATH,
  upgradeCanFix,
  upgradeFindingCleared,
  upgradePushSubject,
  upgradeResultFixes,
  upgradeResultPath,
  upgradeSmaller,
  upgradeStepLabel,
  upgradeStepPassed,
  upgradeTrialRunning,
  upgradeVerdictTone,
  type UpgradeResultDone,
  type UpgradeResultPR,
  type UpgradeResultState,
  type UpgradeTrial,
} from "@/lib/securityUpgrade";
import { useSecurityScan } from "./useSecurityScan";

// UpgradeTrialResult is the result part of "Try this upgrade" (result lane,
// 2026-12-15): the result, each step, what came back and what the upgrade
// brings in, then what a person does next, each a button with its own
// confirm: create a branch (a normal branch, in their own git name), apply
// to the folder (only when it is clean and where the trial started), open a
// pull request in a dashboard terminal (a GitHub remote and gh), scan again
// (and whether the finding cleared), delete the trial's ref, and, for a
// trial that failed, first Fix with an agent and, when a smaller version
// fixes this finding alone, that version's trial. A step that failed shows
// its output without being opened. The server decides what is offered
// and says why not; the dialog shows the same buttons when reopened. A why
// not that sends the person outside the dialog (no git name and email,
// changes in the folder, no GitHub remote, no gh) carries its fix from the
// one fix table (lib/codeSecurityFixes, family "result"), with a terminal
// opened in the project folder, and "Check again" reads the state again.

function Heading({ id, children }: { id: string; children: React.ReactNode }) {
  return (
    <h3 id={id} className="m-0 text-[11px] font-medium uppercase tracking-wide text-fg-3">
      {children}
    </h3>
  );
}

function Why({ text, testId }: { text?: string; testId?: string }) {
  if (!text) return null;
  return (
    <p className="m-0 text-[11.5px] text-fg-3" data-testid={testId}>
      {text}
    </p>
  );
}

/** ResultFix is the fix of a why-not code the fix table has a row for. */
function ResultFix({ code, folder, subject, testId }: { code?: string; folder: string; subject?: string; testId?: string }) {
  if (!code || !UPGRADE_RESULT_FIX_CODES.includes(code)) return null;
  return (
    <p className="m-0 text-[11.5px]" data-testid={testId}>
      <FixActions family="result" code={code} subject={subject} folder={folder} showWords={false} />
    </p>
  );
}

function Steps({ trial }: { trial: UpgradeTrial }) {
  if (trial.steps.length === 0) return null;
  return (
    <ul className="m-0 list-none space-y-1 p-0">
      {trial.steps.map((s, i) => (
        <li key={i}>
          <details className="group" open={!upgradeStepPassed(s)}>
            <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2">
              <ChevronRight size={12} aria-hidden className="shrink-0 text-fg-3 transition-transform group-open:rotate-90" />
              <Pill variant={upgradeStepPassed(s) ? "success" : "danger"}>{upgradeStepPassed(s) ? "passed" : `exit ${s.exit_code}`}</Pill>
              <span className="text-fg-1">{upgradeStepLabel(s)}</span>
              <span className="text-fg-3">{`${s.seconds.toFixed(1)}s`}</span>
            </summary>
            <p className="m-0 mt-1 break-all font-mono text-[11.5px] text-fg-2">{s.command}</p>
            {s.output && (
              <pre className="m-0 mt-1 max-h-56 overflow-auto whitespace-pre-wrap rounded-2 bg-bg-2 p-2 text-[11px] text-fg-2">
                {s.truncated ? `(earlier output cut)\n${s.output}` : s.output}
              </pre>
            )}
          </details>
        </li>
      ))}
    </ul>
  );
}

/** Returned says what came back and where, in words a person can act on. */
function Returned({ trial }: { trial: UpgradeTrial }) {
  if (!trial.branch) return trial.return_note ? <p className="m-0 text-fg-2">{trial.return_note}</p> : null;
  return (
    <p className="m-0 text-fg-2">
      {"The upgrade came back as one commit on the trial's ref "}
      <span className="break-all font-mono text-fg-1">{trial.branch}</span>
      {", which git branch does not list. Your working folder was not changed."}
    </p>
  );
}

function NextSteps({ trial, onFix, onSmaller }: { trial: UpgradeTrial; onFix?: () => void; onSmaller?: () => void }) {
  const result = useApi<UpgradeResultState>(upgradeResultPath(trial.id), undefined, [trial.id]);
  const st = result.data;
  const dock = useOptionalLaunchDock();
  const [name, setName] = useState<string | null>(null);
  const [prBranch, setPRBranch] = useState<string>("");
  const [busy, setBusy] = useState<string | null>(null);
  const [said, setSaid] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [scanned, setScanned] = useState(false);
  const scan = useSecurityScan(() => {
    setScanned(true);
    result.reload();
  });

  async function act<T>(what: string, path: string, body: Record<string, unknown>, then: (out: T) => void) {
    if (!st || busy) return;
    setBusy(what);
    setFailed(null);
    setSaid(null);
    try {
      const out = await securityPost<T>(path, st.confirm_token, { id: trial.id, ...body });
      then(out);
      result.reload();
    } catch (e) {
      setFailed(apiReason(e));
    } finally {
      setBusy(null);
    }
  }

  if (result.loading && !st) return <p className="m-0 text-fg-3">Reading what can be done next...</p>;
  if (result.error && !st) {
    return (
      <p role="alert" className="m-0 text-danger">
        {`What can be done next could not be read: ${apiReason(result.error)}`}
      </p>
    );
  }
  if (!st) return null;
  const branchName = name ?? st.default_branch;
  const branches = st.branches ?? [];
  const pr = prBranch || branches[branches.length - 1] || "";
  const canFix = !!onFix && (st.can_fix || upgradeCanFix(trial));
  const smaller = onSmaller ? upgradeSmaller(trial) : "";
  const pushSubject = upgradePushSubject(st, pr);
  const fixes = upgradeResultFixes(st);
  return (
    <section aria-labelledby="upgrade-result-next" className="space-y-3" data-testid="upgrade-result-next">
      <Heading id="upgrade-result-next">What next</Heading>
      {(canFix || smaller) && (
        <div className="flex flex-wrap items-center gap-2">
          {canFix && (
            <Button variant="primary" size="sm" iconLeft={Bot} onClick={onFix} data-testid="upgrade-trial-fix">
              Fix with an agent
            </Button>
          )}
          {smaller && (
            <Button variant="secondary" size="sm" iconLeft={FlaskConical} onClick={onSmaller} data-testid="upgrade-trial-smaller">
              {`Try ${smaller} instead`}
            </Button>
          )}
        </div>
      )}
      {st.ref_words && (
        <p className="m-0 text-warn" data-testid="upgrade-result-ref-words">
          {st.ref_words}
        </p>
      )}
      {st.ref_state !== "none" && (
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              aria-label="Branch name"
              className="min-w-[16rem] flex-1 rounded-2 border border-line-2 bg-bg-1 px-2 py-1 font-mono text-[12px] text-fg-1"
              value={branchName}
              disabled={!st.can_branch || busy != null}
              spellCheck={false}
              onChange={(e) => setName(e.target.value)}
              data-testid="upgrade-result-branch-name"
            />
            <ConfirmButton
              size="sm"
              variant="secondary"
              iconLeft={GitBranch}
              disabled={!st.can_branch || busy != null || branchName.trim() === ""}
              loading={busy === "branch"}
              armedNote={`Creates branch ${branchName.trim()} with the upgrade, as one commit${st.identity ? ` by ${st.identity}` : ""} on the commit the trial started from. Your folder and your current branch stay as they are.`}
              onConfirm={() =>
                void act<UpgradeResultDone>("branch", UPGRADE_RESULT_BRANCH_PATH, { name: branchName.trim() }, (out) => {
                  setSaid(out.words);
                  setName(null);
                  if (out.branch) setPRBranch(out.branch);
                })
              }
            >
              Create a branch
            </ConfirmButton>
          </div>
          {!st.can_branch && <Why text={st.branch_why} testId="upgrade-result-branch-why" />}
          <ResultFix code={st.branch_code} folder={st.project_root} testId="upgrade-result-branch-fix" />
          {branches.length > 0 && <Why text={`Branches made from this trial: ${branches.join(", ")}.`} testId="upgrade-result-branches" />}
        </div>
      )}
      {st.ref_state !== "none" && (
        <div className="space-y-1">
          <ConfirmButton
            size="sm"
            variant="secondary"
            iconLeft={FolderInput}
            disabled={!st.can_apply || busy != null}
            loading={busy === "apply"}
            armedNote={`Puts the upgraded files into ${st.project_root} as staged changes. Your commits and branches stay as they are; commit the changes when you are ready.`}
            onConfirm={() => void act<UpgradeResultDone>("apply", UPGRADE_RESULT_APPLY_PATH, {}, (out) => setSaid(out.words))}
          >
            Apply to my folder
          </ConfirmButton>
          {st.applied_note ? <Why text={st.applied_note} testId="upgrade-result-applied" /> : !st.can_apply && <Why text={st.apply_why} testId="upgrade-result-apply-why" />}
          {!st.applied_note && <ResultFix code={st.apply_code} folder={st.project_root} testId="upgrade-result-apply-fix" />}
        </div>
      )}
      <div className="space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          {branches.length > 1 && (
            <select
              aria-label="Branch for the pull request"
              className="rounded-2 border border-line-2 bg-bg-1 px-2 py-1 font-mono text-[12px] text-fg-1"
              value={pr}
              onChange={(e) => setPRBranch(e.target.value)}
            >
              {branches.map((b) => (
                <option key={b} value={b}>
                  {b}
                </option>
              ))}
            </select>
          )}
          <ConfirmButton
            size="sm"
            variant="secondary"
            iconLeft={GitPullRequest}
            disabled={!st.can_pull_request || !dock || busy != null}
            loading={busy === "pr"}
            armedNote={`Opens a terminal that pushes ${pr} to ${st.github_remote ?? "the GitHub remote"} (no git hooks run) and runs gh pr create there.`}
            onConfirm={() =>
              void act<UpgradeResultPR>("pr", UPGRADE_RESULT_PR_PATH, { branch: pr }, (out) => {
                setSaid(out.words);
                dock?.launch({ token: out.handle, tool: out.label, sessionId: "", hasProjectRoot: false });
              })
            }
          >
            Open a pull request
          </ConfirmButton>
        </div>
        {!st.can_pull_request && <Why text={st.pull_request_why} testId="upgrade-result-pr-why" />}
        {st.pull_request_code === "no_github_remote" && !pushSubject ? (
          <Why text="Create a branch first; its push command is then here." testId="upgrade-result-push-later" />
        ) : (
          <ResultFix
            code={st.pull_request_code}
            folder={st.project_root}
            subject={st.pull_request_code === "no_gh" ? "gh" : pushSubject}
            testId="upgrade-result-pr-fix"
          />
        )}
      </div>
      {fixes.length > 0 && (
        <div>
          <Button variant="ghost" size="sm" iconLeft={RefreshCw} disabled={result.loading} onClick={() => result.reload()} data-testid="upgrade-result-check-again">
            Check again
          </Button>
        </div>
      )}
      <div className="space-y-1">
        <ConfirmButton
          size="sm"
          variant="secondary"
          iconLeft={RefreshCw}
          disabled={!st.project_root_hash || scan.running || scan.sending}
          loading={scan.running}
          armedNote="Scans this project again with every ready scanner. When it ends, this says whether the finding cleared."
          onConfirm={() => {
            setScanned(false);
            if (st.project_root_hash) void scan.startProject(st.project_root_hash);
          }}
        >
          {scan.running ? "Scanning..." : "Scan again"}
        </ConfirmButton>
        {scanned && (
          <p
            className={upgradeFindingCleared(st.finding_status) ? "m-0 text-success" : "m-0 text-fg-1"}
            role="status"
            data-testid="upgrade-result-scan"
          >
            {[st.finding_words, st.package_words].filter(Boolean).join(" ")}
          </p>
        )}
        {!scanned && upgradeFindingCleared(st.finding_status) && <Why text={st.finding_words} />}
      </div>
      {(st.can_forget || st.ref_state === "removed") && (
        <div className="space-y-1">
          <ConfirmButton
            size="sm"
            variant="ghost"
            iconLeft={Trash2}
            disabled={!st.can_forget || busy != null}
            loading={busy === "forget"}
            armedNote={`Deletes ${st.ref ?? "the trial's ref"} from the repository. Branches made from it are kept.`}
            onConfirm={() => void act<UpgradeResultDone>("forget", UPGRADE_RESULT_FORGET_PATH, {}, (out) => setSaid(out.words))}
          >
            Delete the trial's ref
          </ConfirmButton>
        </div>
      )}
      {said && (
        <p className="m-0 text-fg-1" role="status" data-testid="upgrade-result-said">
          {said}
        </p>
      )}
      {failed && (
        <p role="alert" className="m-0 text-danger" data-testid="upgrade-result-failed">
          {failed}
        </p>
      )}
    </section>
  );
}

export function UpgradeTrialResult({ trial, onFix, onSmaller }: { trial: UpgradeTrial; onFix?: () => void; onSmaller?: () => void }) {
  const running = upgradeTrialRunning(trial);
  const bringsIn = trial.brings_in;
  return (
    <section aria-labelledby="upgrade-trial-result" className="space-y-3" data-testid="upgrade-trial-result">
      <Heading id="upgrade-trial-result">Result</Heading>
      {running ? (
        <p className="m-0 text-fg-2" role="status">
          {`Running step ${trial.steps.length + 1}. This can take several minutes.`}
        </p>
      ) : (
        <div className="space-y-1">
          <Pill variant={upgradeVerdictTone(trial.verdict.code)}>{trial.verdict.words}</Pill>
          <p className="m-0 text-fg-1">{trial.verdict.reason}</p>
        </div>
      )}
      <Steps trial={trial} />
      {!running && (
        <div className="space-y-1">
          <Returned trial={trial} />
          {trial.lock_check && (
            <p className={trial.lock_check.known && !trial.lock_check.holds ? "m-0 text-fg-1" : "m-0 text-warn"} data-testid="upgrade-trial-lockcheck">
              {trial.lock_check.words}
            </p>
          )}
          {bringsIn && (
            <p className={bringsIn.checked && (bringsIn.vulnerable ?? []).length === 0 ? "m-0 text-fg-1" : "m-0 text-warn"} data-testid="upgrade-trial-brings-in">
              {bringsIn.words}
            </p>
          )}
          {trial.diff && (
            <pre
              className="m-0 max-h-72 overflow-auto whitespace-pre rounded-2 bg-bg-2 p-2 text-[11px] text-fg-2"
              data-testid="upgrade-trial-diff"
            >
              {trial.diff_truncated ? `${trial.diff}\n(diff cut)` : trial.diff}
            </pre>
          )}
          <p className="m-0 text-[11.5px] text-fg-3">The finding closes only when a later scan no longer finds it.</p>
        </div>
      )}
      {!running && <NextSteps trial={trial} onFix={onFix} onSmaller={onSmaller} />}
    </section>
  );
}
