import { useEffect, useState } from "react";
import { FlaskConical, Search } from "lucide-react";
import { Button, Modal, Pill, Skeleton } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { apiReason } from "@/lib/api";
import { securityPost } from "@/lib/codeSecurityExceptions";
import { dateTime } from "@shared/lib/displayFormat";
import { FixActions } from "@/components/security/FixActions";
import {
  UPGRADE_CHOICE_THIS_ONLY,
  UPGRADE_LOOKUP_PATH,
  UPGRADE_RUN_PATH,
  upgradeAnswerTone,
  upgradeChainText,
  upgradeChangeText,
  upgradeHostsKnown,
  upgradeLookupBody,
  upgradePlannedChoice,
  upgradePlanPath,
  upgradePlanSettled,
  upgradeRunBody,
  upgradeTrialPath,
  upgradeTrialRunning,
  upgradeTrialsPath,
  upgradeVerdictTone,
  type UpgradeIndirect,
  type UpgradeTrial,
  type UpgradeTrialPlan,
  type UpgradeTrials,
  type UpgradeVersionChoice,
} from "@/lib/securityUpgrade";
import { UpgradeTrialResult } from "./UpgradeTrialResult";

// UpgradeTrialDialog is the finding drawer's "Try this upgrade" (security
// gap closure plan section 3 S7): the server's plan for one vulnerable
// dependency (the install, build and test commands, editable; the version
// change and the commit, fixed), the registry hosts the sandbox may reach,
// what is copied and what runs, and the agreement. Run starts the trial (no
// agent runs); the dialog then follows it to one of five plain results,
// never "safe", with each step, the branch that came back and its diff. A
// result that broke offers Fix with an agent, which hands the agent the
// change and the failing output. The finding closes only on a later scan.
//
// For a package pulled in by others (S6) the dialog first shows who brings
// it in, then "Look up what to upgrade" (the registry is read in a sandbox;
// no agent runs), the answer for each direct package, and the choices: a
// direct upgrade, a refresh, or the package manager's own override, each
// tried the same way.

const POLL_MS = 2000;

function Heading({ id, children }: { id: string; children: React.ReactNode }) {
  return (
    <h3 id={id} className="m-0 text-[11px] font-medium uppercase tracking-wide text-fg-3">
      {children}
    </h3>
  );
}

function CommandField({
  label,
  value,
  onChange,
  disabled,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  disabled: boolean;
}) {
  return (
    <label className="block space-y-0.5">
      <span className="text-[11.5px] text-fg-3">{label}</span>
      <input
        type="text"
        className="w-full rounded-2 border border-line-2 bg-bg-1 px-2 py-1 font-mono text-[12px] text-fg-1"
        value={value}
        placeholder="(skipped)"
        disabled={disabled}
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
        data-testid={`upgrade-trial-${label.toLowerCase()}`}
      />
    </label>
  );
}

function IndirectSection({
  ind,
  name,
  choice,
  onChoice,
  onLookup,
  lookingUp,
  lookupError,
  toolName,
  onFixed,
}: {
  ind: UpgradeIndirect;
  name: string;
  /** The package manager the lookup runs (a missing one's install page). */
  toolName: string;
  /** An in-place fix (turning the sandbox on) reads the plan again. */
  onFixed: () => void;
  choice: string;
  onChoice: (id: string) => void;
  onLookup: () => void;
  lookingUp: boolean;
  lookupError: string | null;
}) {
  const answers = ind.lookup?.answers ?? [];
  return (
    <section aria-labelledby="upgrade-trial-indirect" className="space-y-2" data-testid="upgrade-trial-indirect">
      <Heading id="upgrade-trial-indirect">{`Who brings ${name} in`}</Heading>
      {ind.chains.length > 0 ? (
        <ul className="m-0 list-none space-y-0.5 p-0">
          {ind.chains.map((c, i) => (
            <li key={i} className="break-all font-mono text-[11.5px] text-fg-1">
              {upgradeChainText(c)}
            </li>
          ))}
          {ind.capped && <li className="text-[11.5px] text-fg-3">More chains were not read.</li>}
        </ul>
      ) : (
        <p className="m-0 text-fg-2">
          {ind.needs_lookup && !ind.lookup ? "The lookup reads who brings it in." : "The lock file shows no package of the project that brings it in."}
        </p>
      )}
      {ind.needs_lookup && (
        <div className="space-y-1">
          <p className="m-0 text-fg-2">{ind.notice}</p>
          <Button
            variant={ind.lookup ? "ghost" : "secondary"}
            size="sm"
            iconLeft={Search}
            disabled={!ind.lookup_ready || lookingUp}
            onClick={onLookup}
            data-testid="upgrade-trial-lookup"
          >
            {lookingUp ? "Looking up..." : ind.lookup ? "Look up again" : "Look up what to upgrade"}
          </Button>
          {!ind.lookup_ready && ind.lookup_not_ready && (
            <p className="m-0 text-warn">
              {ind.lookup_not_ready}{" "}
              <FixActions family="upgrade" code={ind.lookup_not_ready_code} subject={toolName} showWords={false} onFixed={onFixed} />
            </p>
          )}
          {lookupError && (
            <p role="alert" className="m-0 text-danger">
              {lookupError}
            </p>
          )}
          {ind.lookup?.note && <p className="m-0 text-fg-2">{ind.lookup.note}</p>}
          {answers.length > 0 && (
            <ul className="m-0 list-none space-y-1 p-0" data-testid="upgrade-trial-answers">
              {answers.map((a) => (
                <li key={a.direct.name} className="flex flex-wrap items-center gap-2">
                  <Pill variant={upgradeAnswerTone(a.kind)}>{a.direct.name}</Pill>
                  <span className="text-fg-1">{a.words}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {ind.choices.length > 0 && (
        <fieldset className="m-0 space-y-1 border-0 p-0" data-testid="upgrade-trial-choices">
          <legend className="mb-1 text-[11.5px] text-fg-3">What to try</legend>
          {ind.choices.map((c) => (
            <label key={c.id} className="flex items-start gap-2">
              <input
                type="radio"
                name="upgrade-choice"
                className="mt-0.5"
                checked={(choice || ind.choice) === c.id}
                onChange={() => onChoice(c.id)}
              />
              <span className="space-y-0.5">
                <span className="block text-fg-1">{c.label}</span>
                {c.note && <span className="block text-[11.5px] text-fg-3">{c.note}</span>}
              </span>
            </label>
          ))}
        </fieldset>
      )}
    </section>
  );
}

/** VersionSection picks the version to try, when a smaller one fixes this finding alone. */
function VersionSection({ versions, choice, onChoice }: { versions: UpgradeVersionChoice[]; choice: string; onChoice: (id: string) => void }) {
  return (
    <fieldset className="m-0 space-y-1 border-0 p-0" data-testid="upgrade-trial-versions">
      <legend className="mb-1 text-[11.5px] text-fg-3">Version to try</legend>
      {versions.map((v) => (
        <label key={v.id} className="flex items-start gap-2">
          <input type="radio" name="upgrade-version" className="mt-0.5" checked={choice === v.id} onChange={() => onChoice(v.id)} />
          <span className="text-fg-1">
            <span className="font-mono">{v.version}</span>
            {` (${v.words})`}
          </span>
        </label>
      ))}
    </fieldset>
  );
}

function EarlierTrials({ trials, onShow }: { trials: UpgradeTrial[]; onShow: (id: string) => void }) {
  if (trials.length === 0) return null;
  return (
    <section aria-labelledby="upgrade-trial-earlier" className="space-y-1" data-testid="upgrade-trial-earlier">
      <Heading id="upgrade-trial-earlier">Earlier trials of this finding</Heading>
      <ul className="m-0 list-none space-y-1 p-0">
        {trials.map((t) => (
          <li key={t.id} className="flex flex-wrap items-center gap-2">
            <span className="text-fg-3">{dateTime(t.started_at)}</span>
            {upgradeTrialRunning(t) ? (
              <Pill variant="neutral">running</Pill>
            ) : (
              <Pill variant={upgradeVerdictTone(t.verdict.code)}>{t.verdict.words}</Pill>
            )}
            <span className="text-fg-2">{upgradeChangeText(t)}</span>
            <Button variant="ghost" size="sm" onClick={() => onShow(t.id)}>
              Show
            </Button>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function UpgradeTrialDialog({
  findingId,
  onClose,
  onFixBroke,
}: {
  /** The dependency finding; null keeps the dialog closed. */
  findingId: string | null;
  onClose: () => void;
  /** Opens Fix with an agent for the finding with the broken trial. */
  onFixBroke?: (findingId: string, trialId: string) => void;
}) {
  const [trialId, setTrialId] = useState<string | null>(null);
  const [choice, setChoice] = useState("");
  const [lookingUp, setLookingUp] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const plan = useApi<UpgradeTrialPlan>(findingId && !trialId ? upgradePlanPath(findingId, choice) : null, undefined, [
    findingId,
    choice,
  ]);
  const [cmds, setCmds] = useState({ install: "", build: "", test: "" });
  const [agree, setAgree] = useState(false);
  const [busy, setBusy] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  // The trial is read again until it has ended. The answer on screen can
  // still be the previous trial's for a moment (Try again), so only an
  // answer of this trial counts, and only this trial stops the reading.
  const [endedId, setEndedId] = useState<string | null>(null);
  const trialRead = useApi<UpgradeTrial>(trialId ? upgradeTrialPath(trialId) : null, undefined, [trialId], {
    refreshMs: trialId && endedId !== trialId ? POLL_MS : 0,
  });
  const trial = { data: trialId && trialRead.data?.id === trialId ? trialRead.data : null, error: trialRead.error };
  const earlier = useApi<UpgradeTrials>(findingId && !trialId ? upgradeTrialsPath(findingId) : null, undefined, [findingId]);
  const p = plan.data;
  useEffect(() => {
    if (p?.offered) setCmds({ install: p.plan.install, build: p.plan.build, test: p.plan.test });
  }, [p]);
  useEffect(() => {
    if (trial.data && !upgradeTrialRunning(trial.data)) setEndedId(trial.data.id);
  }, [trial.data]);
  // Reopened later, the dialog shows the finding's last trial with what can
  // be done next; "Try again" goes back to the plan.
  const [reopened, setReopened] = useState(false);
  useEffect(() => {
    const last = earlier.data?.trials?.[0];
    if (reopened || trialId || !last) return;
    setReopened(true);
    setTrialId(last.id);
  }, [earlier.data, reopened, trialId]);

  async function lookup() {
    if (!findingId || !p || lookingUp) return;
    setLookingUp(true);
    setLookupError(null);
    try {
      await securityPost<UpgradeTrialPlan>(UPGRADE_LOOKUP_PATH, p.confirm_token, upgradeLookupBody(findingId));
      plan.reload();
    } catch (e) {
      setLookupError(apiReason(e));
    } finally {
      setLookingUp(false);
    }
  }

  async function run() {
    if (!findingId || !p || busy) return;
    setBusy(true);
    setRunError(null);
    try {
      const body = upgradeRunBody(findingId, cmds, agree, upgradePlannedChoice(p));
      const t = await securityPost<UpgradeTrial>(UPGRADE_RUN_PATH, p.confirm_token, body);
      setTrialId(t.id);
    } catch (e) {
      setRunError(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  const f = p?.finding ?? trial.data?.finding;
  const canRun =
    !!p && p.offered && p.ready && upgradePlanSettled(p, choice) && p.plan.apply !== "" && agree && cmds.install.trim() !== "" && !busy && !trialId && !lookingUp;
  const subtitle = f
    ? p?.indirect
      ? `${f.name} ${f.version}, pulled in by other packages`
      : `${f.name} ${f.version} to ${f.suggested}`
    : undefined;
  return (
    <Modal
      open={findingId != null}
      onClose={onClose}
      title="Try this upgrade"
      subtitle={subtitle}
      width={720}
      bodyClassName="px-5 py-4"
      footer={
        <div className="flex items-center justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>
            {trialId ? "Close" : "Cancel"}
          </Button>
          {trialId && trial.data && !upgradeTrialRunning(trial.data) && (
            <Button
              variant="secondary"
              iconLeft={FlaskConical}
              onClick={() => {
                setTrialId(null);
                setAgree(false);
              }}
              data-testid="upgrade-trial-again"
            >
              Try again
            </Button>
          )}
          {!trialId && p?.offered && (
            <Button variant="primary" iconLeft={FlaskConical} disabled={!canRun} onClick={() => void run()} data-testid="upgrade-trial-run">
              Run the trial
            </Button>
          )}
        </div>
      }
    >
      <div className="space-y-4 text-[12.5px]" data-testid="upgrade-trial-dialog">
        {plan.loading && !p && !trialId && (
          <div role="status" aria-label="Loading the upgrade plan">
            <Skeleton className="h-24 w-full" />
          </div>
        )}
        {plan.error && !trialId && (
          <p role="alert" className="m-0 text-danger">{`The upgrade plan could not be read: ${apiReason(plan.error)}`}</p>
        )}
        {p && !p.offered && !trialId && (
          <p className="m-0 text-fg-1" data-testid="upgrade-trial-not-offered">
            {p.reason}
          </p>
        )}
        {p && p.offered && !trialId && (
          <>
            {p.indirect && (
              <IndirectSection
                ind={p.indirect}
                name={p.finding.name}
                choice={choice}
                onChoice={setChoice}
                onLookup={() => void lookup()}
                lookingUp={lookingUp}
                lookupError={lookupError}
                toolName={p.plan.tool}
                onFixed={plan.reload}
              />
            )}
            <section aria-labelledby="upgrade-trial-steps" className="space-y-2">
              <Heading id="upgrade-trial-steps">What runs, in a sandbox copy</Heading>
              {p.finding.suggested_words && !p.indirect && (
                <p className="m-0 text-fg-1" data-testid="upgrade-trial-version-words">
                  {p.finding.suggested_words}
                </p>
              )}
              {(p.versions ?? []).length > 1 && <VersionSection versions={p.versions ?? []} choice={choice} onChoice={setChoice} />}
              <p className="m-0 text-fg-2">
                {`In ${p.project_root}${p.plan.subdir !== "." ? `/${p.plan.subdir}` : ""}: install, build and test; then `}
                {p.plan.apply ? (
                  <span className="font-mono text-fg-1">{p.plan.apply}</span>
                ) : (
                  <span className="text-fg-3">the change you choose above</span>
                )}
                {"; then install, build and test again; then a commit. A failing test step is run a second time."}
              </p>
              <CommandField label="Install" value={cmds.install} onChange={(v) => setCmds({ ...cmds, install: v })} disabled={busy} />
              <CommandField label="Build" value={cmds.build} onChange={(v) => setCmds({ ...cmds, build: v })} disabled={busy} />
              <CommandField label="Test" value={cmds.test} onChange={(v) => setCmds({ ...cmds, test: v })} disabled={busy} />
            </section>
            <section aria-labelledby="upgrade-trial-hosts" className="space-y-1">
              <Heading id="upgrade-trial-hosts">Network</Heading>
              {upgradeHostsKnown(p) ? (
                <p className="m-0 text-fg-2">
                  {p.hosts.length > 0
                    ? `The sandbox can reach only: ${p.hosts.join(", ")}.`
                    : "No registry host is allowed on this machine."}
                </p>
              ) : (
                <p className="m-0 text-fg-3">The registry hosts are worked out once the sandbox can run (see below).</p>
              )}
            </section>
            {p.uncommitted && (
              <p className="m-0 text-warn" data-testid="upgrade-trial-uncommitted">
                This folder has changes that are not committed. They are not copied: the trial runs on the last commit.
              </p>
            )}
            {!p.ready && p.not_ready && (
              <p role="alert" className="m-0 text-warn" data-testid="upgrade-trial-not-ready">
                {p.not_ready}{" "}
                <FixActions family="upgrade" code={p.not_ready_code} subject={p.plan.tool} showWords={false} onFixed={plan.reload} />
              </p>
            )}
            <p className="m-0 text-fg-2">{p.notice}</p>
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-0.5" checked={agree} onChange={(e) => setAgree(e.target.checked)} data-testid="upgrade-trial-agree" />
              <span className="text-fg-1">I agree that this project's code and its packages' install scripts run in the sandbox.</span>
            </label>
            {runError && (
              <p role="alert" className="m-0 text-danger">
                {runError}
              </p>
            )}
          </>
        )}
        {!trialId && (
          <EarlierTrials
            trials={earlier.data?.trials ?? []}
            onShow={setTrialId}
          />
        )}
        {trialId && trial.error && !trial.data && (
          <p role="alert" className="m-0 text-danger">{`The trial could not be read: ${apiReason(trial.error)}`}</p>
        )}
        {trialId && !trial.data && !trial.error && (
          <div role="status" aria-label="Loading the trial">
            <Skeleton className="h-24 w-full" />
          </div>
        )}
        {trial.data && (
          <UpgradeTrialResult
            trial={trial.data}
            onFix={onFixBroke && findingId ? () => onFixBroke(findingId, trial.data!.id) : undefined}
            onSmaller={() => {
              setChoice(UPGRADE_CHOICE_THIS_ONLY);
              setTrialId(null);
              setAgree(false);
            }}
          />
        )}
      </div>
    </Modal>
  );
}
