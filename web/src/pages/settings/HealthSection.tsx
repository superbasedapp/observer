import {
  CircleAlert,
  Download,
  Info,
  RefreshCw,
  Server,
  type LucideIcon,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  Button,
  ChartShell,
  Icon,
  Pill,
  SegmentedControl,
  Table,
  Tooltip,
  TruncatedPath,
} from "@/components/primitives";
import { Suspense, useState } from "react";
import { ChartState } from "@/components/ChartState";
import { Summary } from "@/components/Summary";
import { RestartOverlay } from "@/components/RestartOverlay";
import { DoctorChecks } from "@/components/DoctorChecks";
import { IntegrityCheckCard } from "./IntegrityCheckCard";
import { UpdateRollbackControls } from "./UpdateRollbackControls";
import { useApi } from "@/lib/useApi";
import { useTileVisible } from "@/lib/useComponents";
import { useDaemonRestart, type RestartStatus } from "@/lib/useDaemonRestart";
import { restartCardNote } from "@/lib/restartConfirm";
import { restartControlView } from "@/lib/restartControl";
import { isRemoteView } from "@/lib/remote";
import { integrityHealthRow } from "@/lib/integrity";
import { isUpdateAvailable, useUpdateCheck } from "@/lib/version";
import { npmUpdateCommand } from "@/lib/npmCommand";
import { useHostOS } from "@/lib/keyPlatform";
import { fmtDateTime } from "@/lib/format";
import { fetchJSON, localConfirmHeaders } from "@/lib/api";
import type { Status as LaunchTerminalStatus } from "@/lib/launchStatus";
// Settings is in every distro; the terminal is not (lib/components.gen.ts).
import { LAUNCH_TERMINAL as LaunchTerminal } from "@/lib/components.gen";
import {
  UPDATE_AUTO_APPLY_PATH,
  autoApplyBody,
  autoApplyChoice,
  autoApplyOptions,
  autoApplyWords,
  type AutoApplyChoice,
  type UpdateAutoApplyView,
} from "@/lib/updateAutoApply";
import { markRestartPending } from "@/lib/restartPending";
import {
  UPDATE_TERMINAL_PATH,
  UPDATE_TERMINAL_RESTART_NOTE,
  updateTerminalView,
  type UpdateTerminalPlan,
} from "@/lib/updateTerminal";
import type {
  DoctorReport,
  HealthFailuresResponse,
  IntegrityStatus,
  StatusSnapshot,
  UpdateStatusResponse,
} from "@/lib/types";

// HealthSection — the `observer doctor` checks in the dashboard
// (usability arc P4.8 / review row D1). Read-only; the Details lines
// carry each check's remediation hint, exactly as the CLI prints
// them. Runs on open and on Re-run only (the DB integrity check is
// not free on a large observer.db). `icon` is the section glyph from the
// Settings SECTIONS table, drawn on the Health card title.
export function HealthSection({ icon }: { icon?: LucideIcon }) {
  return (
    <>
      <div id="daemon">
        <DaemonCard />
      </div>
      <div className="mt-4">
        <UpdateCard />
      </div>
      <div className="mt-4">
        <DoctorCard icon={icon} />
      </div>
      <div className="mt-4">
        <div id="integrity">
          <IntegrityCheckCard />
        </div>
      </div>
      <div className="mt-4">
        <FailuresCard />
      </div>
    </>
  );
}

// DaemonCard — on-demand "Restart daemon" control (usability follow-up). The
// same graceful shutdown + self re-exec the pending-config banner uses, always
// reachable so the operator can load a freshly-built binary without dropping to
// the CLI. Honest about the cost + the standalone-dashboard 501: the line
// beside the button says whether this daemon keeps its proxy port open across
// the restart (the owner-local restart report, never read through a remote
// view; v1.49.2 N10).
function DaemonCard() {
  const { restarting, error, restart } = useDaemonRestart();
  const remote = isRemoteView();
  const report = useApi<RestartStatus>(remote ? null : "/api/admin/restart");
  const view = restartControlView({ remote, status: report.data, pending: false, restarting });
  if (restarting) {
    return (
      <RestartOverlay
        title="Restarting the daemon…"
        body="Applying your changes and reconnecting. This page reloads automatically when the new process is up."
      />
    );
  }
  return (
    <ChartShell
      title="Daemon"
      icon={Server}
      sub="Restart the running daemon to load a freshly-built binary or apply saved config - without dropping to the CLI."
    >
      {/* L-495: where this dashboard cannot restart the daemon (a remote
          view, the standalone `observer dashboard`, a refusal of this
          daemon), the card says why and names the command instead of a
          button that would fail. The frame's Restart control does the same
          on every page (lib/restartControl.ts decides both). */}
      {view.kind === "unavailable" ? (
        <p className="text-[11.5px] text-fg-2" data-testid="daemon-restart-unavailable">
          {view.reason} Run <code className="font-mono text-fg-1">{view.command}</code> on the machine.
        </p>
      ) : (
        <div className="flex flex-wrap items-center gap-3">
          <Button
            variant="soft"
            onClick={() =>
              void restart({
                title: "Restart the daemon now?",
                lead: "This loads a freshly built binary and applies saved config.",
              })
            }
          >
            Restart daemon
          </Button>
          <span className="text-[11.5px] text-fg-3">{restartCardNote(report.data)}</span>
        </div>
      )}
      {error && <p className="mt-2 text-[11.5px] text-danger">Restart failed - {error}</p>}
    </ChartShell>
  );
}

// UpdateCard — the user-initiated update check (zero-network hardening
// pass, 2026-07-30). Nothing here fetches on mount: the "Check for
// updates" button is the only thing that ever contacts npm, and it
// does so exactly once per click. See web/src/lib/version.ts and
// `observer privacy` for the same claim verified from the CLI side.
function UpdateCard() {
  // Only the version is read; select it so the 5 s status poll does not
  // re-render the card.
  const status = useApi<StatusSnapshot, string | null>("/api/status", undefined, [], {
    select: (s) => s.version ?? null,
  });
  const current = status.data ?? undefined;
  const { latest, checking, error, lastCheckedAt, checkNow } =
    useUpdateCheck();
  const updateAvailable = isUpdateAvailable(current, latest);
  const hostOS = useHostOS();
  // The org-served half reads /api/update: hidden when that component is not
  // active here (T-670); the npm check above is core and always shown.
  const showOrgUpdate = useTileVisible()({ route: "/api/update/status" });
  return (
    <ChartShell
      title="Updates"
      icon={Download}
      sub="Checks npmjs.org only when you click below - never automatically, never in the background. No other page or timer triggers this request."
    >
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-[11.5px] text-fg-3">
          Running{" "}
          <span className="font-mono text-fg-1">
            v{current || "dev"}
          </span>
        </span>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => void checkNow()}
          loading={checking}
        >
          {checking ? "Checking npm…" : "Check for updates"}
        </Button>
        {lastCheckedAt && !checking && (
          <span className="text-[11px] text-fg-4">
            last checked {fmtDateTime(new Date(lastCheckedAt).toISOString())}
          </span>
        )}
      </div>
      {error && (
        <p className="mt-2 text-[11.5px] text-danger">
          Couldn’t reach registry.npmjs.org - check your network and try
          again.
        </p>
      )}
      {!error && latest && (
        <p className="mt-2 text-[11.5px]">
          {updateAvailable ? (
            <>
              <span className="text-accent">v{latest} is available</span> -
              update with <kbd>{npmUpdateCommand(hostOS)}</kbd> or{" "}
              <kbd>pipx upgrade superbased-observer</kbd>, or run the new
              installer from{" "}
              <a
                href="https://superbased.app/download"
                target="_blank"
                rel="noreferrer"
                className="text-accent hover:underline"
              >
                superbased.app/download
              </a>
              . Read the{" "}
              <a
                href={`https://github.com/superbasedapp/observer/releases/tag/v${latest}`}
                target="_blank"
                rel="noreferrer"
                className="text-accent hover:underline"
              >
                release notes
              </a>
              .
            </>
          ) : (
            <span className="text-fg-3">
              You’re on the latest published version.
            </span>
          )}
        </p>
      )}
      {!error && latest && updateAvailable && <UpdateInTerminal />}
      {showOrgUpdate && <OrgUpdatePosture />}
      {showOrgUpdate && <UpdateHistory />}
      {showOrgUpdate && <UpdateRollbackControls />}
    </ChartShell>
  );
}

// UpdateInTerminal is "Update in a terminal" (dashboard-cli-parity L5, B-S5):
// it runs this install's own update command (npm or pipx, a fixed argv the
// daemon picks from the install method) in an in-dashboard setup terminal.
// Read only once a check found a newer version; when the daemon has no
// command for this install it shows its reason, which names what to run.
function UpdateInTerminal() {
  const plan = useApi<UpdateTerminalPlan>(UPDATE_TERMINAL_PATH);
  const view = updateTerminalView(plan.data, true);
  const [handle, setHandle] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [finished, setFinished] = useState(false);

  async function start() {
    if (busy) return;
    setBusy(true);
    setErr(null);
    setFinished(false);
    try {
      const res = await fetchJSON<{ handle?: string; error?: string }>(UPDATE_TERMINAL_PATH, undefined, {
        method: "POST",
        headers: await localConfirmHeaders(),
        body: "{}",
      });
      if (res.handle) setHandle(res.handle);
      else setErr(res.error ?? "could not start the update terminal");
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  function onStatus(s: LaunchTerminalStatus) {
    if (s === "exited") {
      setHandle(null);
      setFinished(true);
    }
  }

  // cancel TERMINATES the setup PTY: the daemon keeps a setup child alive for
  // reconnect, so dropping React state alone would leave npm running unseen.
  async function cancel() {
    const h = handle;
    setHandle(null);
    if (!h) return;
    try {
      await fetchJSON(`/api/launch/${encodeURIComponent(h)}`, undefined, { method: "DELETE" });
    } catch {
      /* the idle sweep reaps it as a fallback */
    }
  }

  if (view.kind === "none") return null;
  if (view.kind === "note") {
    return <p className="mt-2 text-[11px] text-fg-3">{view.text}</p>;
  }
  if (!LaunchTerminal) {
    // No terminal to show it in: never spawn an update nobody can watch.
    return (
      <p className="mt-2 text-[11px] text-fg-3">
        This build does not include dashboard terminals. Run <kbd>{view.command}</kbd> in a terminal to
        update this copy.
      </p>
    );
  }
  return (
    <div className="mt-2 space-y-2 text-[11.5px]">
      {!handle && (
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void start()} loading={busy}>
            Update in a terminal
          </Button>
          <span className="text-[11px] text-fg-3">
            runs <kbd>{view.command}</kbd> here
          </span>
        </div>
      )}
      {err && <p className="text-[11px] text-danger">{err}</p>}
      {handle && (
        <>
          <p className="text-[11px] text-fg-3">{UPDATE_TERMINAL_RESTART_NOTE}</p>
          <div className="h-[240px] overflow-hidden rounded-2 border border-line-2">
            <Suspense fallback={null}>
              <LaunchTerminal
                token={handle}
                tool="observer update"
                expanded
                onStatus={onStatus}
                onClose={() => void cancel()}
                onMinimize={() => void cancel()}
              />
            </Suspense>
          </div>
        </>
      )}
      {finished && !handle && (
        <p className="text-[11px] text-fg-3">The update terminal closed. {UPDATE_TERMINAL_RESTART_NOTE}</p>
      )}
    </div>
  );
}

type UpdateHistoryEvent = {
  id: number;
  at: string;
  from_version: string;
  to_version: string;
  state: string;
  error_class?: string;
  detail: string;
};

// UpdateHistory is `observer update history` (backlog item 6, sweep row 23):
// every apply, rollback and refusal this node recorded, newest first, from
// the node-local ledger. Loaded only when opened. A reason can name a local
// path, which is why the read is owner-local and never leaves the machine.
function UpdateHistory() {
  const [open, setOpen] = useState(false);
  const hist = useApi<{ events: UpdateHistoryEvent[] } | null>(open ? "/api/update/history" : null);
  const events = hist.data?.events ?? [];
  return (
    <details
      className="mt-3 border-t border-line-1 pt-3 text-[11.5px]"
      onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}
    >
      <Summary className="w-fit text-fg-3 hover:text-fg-2">Update history (this node)</Summary>
      <div className="mt-2">
        <ChartState
          loading={hist.loading && !hist.data}
          error={hist.error}
          denied={hist.denied}
          deniedPermission={hist.deniedPermission}
          empty={!hist.loading && events.length === 0}
          emptyHint="No update events recorded on this node."
          height={80}
        >
          <Table
            minWidth={560}
            head={
              <tr>
                <th className="pb-1.5 pr-3 font-semibold">When</th>
                <th className="pb-1.5 pr-3 font-semibold">From</th>
                <th className="pb-1.5 pr-3 font-semibold">To</th>
                <th className="pb-1.5 pr-3 font-semibold">State</th>
                <th className="pb-1.5 font-semibold">Detail</th>
              </tr>
            }
          >
            {events.map((e) => (
              <tr key={e.id} className="border-t border-line-1 align-top">
                <td className="whitespace-nowrap py-1.5 pr-3 text-fg-2">{fmtDateTime(e.at)}</td>
                <td className="py-1.5 pr-3 font-mono text-fg-2">{e.from_version || "-"}</td>
                <td className="py-1.5 pr-3 font-mono text-fg-2">{e.to_version || "-"}</td>
                <td className="py-1.5 pr-3">
                  <span className={e.error_class ? "text-danger" : "text-fg-1"}>
                    {e.state}
                    {e.error_class ? ` (${e.error_class})` : ""}
                  </span>
                </td>
                <td className="break-words py-1.5 text-fg-3">{e.detail}</td>
              </tr>
            ))}
          </Table>
        </ChartState>
      </div>
    </details>
  );
}

// AutoApplySwitch is "Update automatically" (dashboard CLI parity B-S7): the
// three-state [update].auto_apply (follow the managed-fleet default, on, off)
// through PUT /api/update/auto-apply, a dry run when a choice is picked and the
// write on Save, then the restart banner ([update] binds at daemon start).
// Before it the card printed the daemon's reason, which tells the reader to
// edit config.toml. When the route is not there (an older daemon, a remote
// viewer) the daemon's own reason stays.
function AutoApplySwitch({ effective, fallback }: { effective: boolean; fallback?: string }) {
  const v = useApi<UpdateAutoApplyView>(UPDATE_AUTO_APPLY_PATH);
  const [pending, setPending] = useState<AutoApplyChoice | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [saved, setSaved] = useState(false);
  if (!v.data) {
    return fallback ? <p className="mt-1 text-fg-4">{fallback}</p> : null;
  }
  const view = v.data;
  const current = autoApplyChoice(view.auto_apply);

  async function put(choice: AutoApplyChoice, dryRun: boolean) {
    const q = dryRun ? "?dry_run=1" : `?base_etag=${encodeURIComponent(view.config_etag ?? "")}`;
    const res = await fetch(UPDATE_AUTO_APPLY_PATH + q, {
      method: "PUT",
      headers: {
        "content-type": "application/json",
        ...(view.confirm_token ? { "X-Observer-Confirm": view.confirm_token } : {}),
      },
      body: JSON.stringify(autoApplyBody(choice)),
    });
    if (!res.ok) {
      const text = await res.text();
      let msg = text;
      try {
        msg = (JSON.parse(text) as { message?: string }).message ?? text;
      } catch {
        // plain-text refusal
      }
      throw new Error(msg.trim() || `HTTP ${res.status}`);
    }
  }

  async function pick(c: AutoApplyChoice) {
    setErr("");
    setSaved(false);
    if (c === current) {
      setPending(null);
      return;
    }
    setBusy(true);
    try {
      // The daemon validates the change and writes nothing.
      await put(c, true);
      setPending(c);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    if (!pending) return;
    setBusy(true);
    setErr("");
    try {
      await put(pending, false);
      markRestartPending("org", ["update.auto_apply"]);
      setPending(null);
      setSaved(true);
      v.reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-2 space-y-1.5" data-testid="update-auto-apply">
      <div className="flex flex-wrap items-center gap-2">
        <span id="update-auto-apply-label" className="text-fg-2">
          Update automatically
        </span>
        <SegmentedControl<AutoApplyChoice>
          size="sm"
          value={pending ?? current}
          onChange={(c) => void pick(c)}
          options={autoApplyOptions(view.auto_apply, effective).map((o) => ({
            value: o.id,
            label: o.label,
            disabled: busy,
            disabledReason: busy ? "Checking the change" : undefined,
          }))}
        />
      </div>
      <p className="text-fg-3">{autoApplyWords(view.auto_apply, effective)}</p>
      {pending && (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-fg-2">Saving writes this node's config.toml; it takes effect after a daemon restart.</span>
          <Button size="sm" variant="primary" disabled={busy} onClick={() => void save()}>
            Save
          </Button>
          <Button size="sm" variant="ghost" disabled={busy} onClick={() => setPending(null)}>
            Cancel
          </Button>
        </div>
      )}
      {saved && <p className="text-fg-2">Saved. Restart the daemon to apply it.</p>}
      {err && <p className="text-danger">{err}</p>}
    </div>
  );
}

// OrgUpdatePosture renders the ORG-SERVED half of the update answer, beside
// the click-gated npm probe above (enterprise update management §3.10, W5).
//
// The two answers are different questions and the card shows both rather than
// picking one: npm says what the public registry has published, the org says
// what THIS fleet is allowed to run and how far this node has got. On an
// enrolled node the org answer is the one that decides.
//
// It reads GET /api/update/status, a LOOPBACK read of state the daemon already
// holds from the push cycle - it adds no outbound request and no timer.
function OrgUpdatePosture() {
  const st = useApi<UpdateStatusResponse>("/api/update/status");
  const d = st.data;
  if (!d) return null;
  if (!d.enabled) {
    return (
      <p className="mt-3 border-t border-line-1 pt-3 text-[11.5px] text-fg-3">
        Org-managed updates are turned off on this node, so nothing here is
        checked against an org server. The npm check above is the only update
        signal. Turn them on under{" "}
        <Link to="/settings?section=org" className="text-accent hover:underline">
          Settings &gt; Org
        </Link>{" "}
        (Advanced, [update] enabled).
      </p>
    );
  }
  const refusal = d.org_refusal;
  return (
    <div className="mt-3 border-t border-line-1 pt-3 text-[11.5px]">
      {refusal && (
        <p className="mb-2 rounded-2 border border-danger/30 bg-danger-soft px-2 py-1.5 text-danger">
          Your org is not accepting this node's data:{" "}
          {refusal.message}
          {refusal.min_version ? (
            <>
              {" "}
              Update to{" "}
              <span className="font-mono">v{refusal.min_version.replace(/^v/, "")}</span>{" "}
              or newer to start sharing again.
            </>
          ) : null}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-fg-3">
        <span>
          Org update state{" "}
          <span className="font-mono text-fg-1">
            {d.state === "unknown" || !d.state ? "not reported" : d.state}
          </span>
        </span>
        {d.channel && (
          <span>
            channel <span className="font-mono text-fg-1">{d.channel}</span>
          </span>
        )}
        {d.target_version && (
          <span>
            target <span className="font-mono text-fg-1">{d.target_version}</span>
          </span>
        )}
        {d.install_method && (
          <span>
            installed via{" "}
            <span className="font-mono text-fg-1">{d.install_method}</span>
          </span>
        )}
        <span>auto-apply {d.auto_apply ? "on" : "off"}</span>
        {d.window && <span>window {d.window}</span>}
      </div>
      <AutoApplySwitch effective={d.auto_apply} fallback={d.auto_apply_reason} />
      {!d.self_apply && d.advice && (
        <p className="mt-1 text-warn">
          This node cannot replace its own binary. {d.advice}
        </p>
      )}
      {d.error_class && (
        <p className="mt-1 text-danger">
          Last update attempt failed at the {d.error_class} step. The update
          history below has the local ledger.
        </p>
      )}
    </div>
  );
}

function DoctorCard({ icon }: { icon?: LucideIcon }) {
  const report = useApi<DoctorReport>("/api/health/doctor");
  // Only the startup integrity verdict is read (select: see UpdateCard).
  const status = useApi<StatusSnapshot, IntegrityStatus | null>("/api/status", undefined, [], {
    select: (s) => s.integrity ?? null,
  });
  const d = report.data;
  // The daemon's persisted STARTUP `PRAGMA quick_check` verdict (RES-3,
  // codebase audit 2026-09-16) is additive to the on-demand `db.integrity`
  // check above: the doctor check above runs fresh right now; this one is
  // the daemon's own background probe from when it opened the database.
  // null when the daemon has never probed (nothing to show).
  const integrityRow = integrityHealthRow(status.data ?? undefined);
  const rows: DoctorReport["checks"] = integrityRow
    ? [
        {
          name: "db.integrity.startup",
          status: integrityRow.status,
          message: integrityRow.message,
        },
        ...(d?.checks ?? []),
      ]
    : (d?.checks ?? []);
  return (
    <ChartShell
      title="Health"
      icon={icon}
      sub="The `observer doctor` checks: database integrity, hook checksums and binary paths, MCP registrations, pidbridge, concurrent daemons, codex hook trust, org enrolment."
    >
      <ChartState
        loading={report.loading}
        stale={report.isStale}
        onRetry={report.reload}
        error={report.error}
        denied={report.denied}
        deniedPermission={report.deniedPermission}
        empty={!report.loading && rows.length === 0}
        emptyHint="No checks returned."
      >
        {/* `=== true` on purpose: the field is absent on the local
            projection (Go `omitempty`) and on any daemon older than the
            feature, and `undefined` must render exactly like `false`. */}
        {d?.local_detail_withheld === true && <RedactionNotice />}
        <DoctorChecks
          rows={rows}
          muted={(c) => c.name === "db.integrity.startup" && c.status === "ok"}
        />
        <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-line-1 pt-3">
          <Button variant="secondary" size="sm" iconLeft={RefreshCw} onClick={report.reload}>
            Re-run checks
          </Button>
          {d && (
            <span className="text-[11.5px] text-fg-3">
              {d.ok} ok · {d.warn} warn · {d.fail} fail
              {d.all_ok && (
                <span className="ml-2 text-success">all checks passed ★</span>
              )}
            </span>
          )}
        </div>
      </ChartState>
    </ChartShell>
  );
}

// RedactionNotice — shown only when GET /api/health/doctor came back as the
// REMOTE-FACING PROJECTION (local_detail_withheld). This is a privacy filter
// working as designed, not a problem with the install, so it wears the same
// neutral chrome as the check rows above it (line-1 / bg-2 / fg-3) with an Info
// glyph — never the warn/danger colours or the ⚠ / ✗ status glyphs the list
// uses, which would read as one more failed check in a list of checks.
//
// The copy deliberately does NOT say the report is fully sanitised. The
// server's own residue note (pathRedactor, health_doctor_redact.go) lists what
// survives: a path under no root this daemon holds, OS-convention paths like
// /etc/codex/*.toml left readable on purpose, and the org enrolment check's
// user email, which substitution cannot touch at all. "some machine detail can
// still come through" is the honest form of that; the reassuring form would be
// false.
function RedactionNotice() {
  const ph = "font-mono text-fg-2";
  return (
    <div
      data-testid="doctor-redaction-notice"
      className="mb-2 flex items-start gap-2 rounded-2 border border-line-1 bg-bg-2 px-3 py-2 text-[11.5px] leading-relaxed text-fg-3"
    >
      <Icon icon={Info} size="sm" className="mt-[2px] shrink-0" />
      <p>
        This device is connected remotely, so machine-specific paths and user
        names appear as placeholders - <code className={ph}>~</code>,{" "}
        <code className={ph}>&lt;config&gt;</code>,{" "}
        <code className={ph}>&lt;other-home&gt;</code> - standing in for real
        locations on the host, and some machine detail can still come through.
        The checks and their results are unchanged; for the unredacted report,
        open this dashboard locally on the host or run{" "}
        <code className={ph}>observer doctor</code> in a terminal there.
      </p>
    </div>
  );
}

// FailuresCard — the failure_context table surfaced (P4.11): recent
// failed commands grouped, recovered-vs-not, deep-link to the session
// where the latest failure happened. Closes the quality loop the data
// has supported since v1 with zero UI.
function FailuresCard() {
  const failures = useApi<HealthFailuresResponse>("/api/health/failures");
  const f = failures.data;
  return (
    <ChartShell
      title="Recent failures"
      icon={CircleAlert}
      sub="Failed commands from the last 7 days, grouped. Recovered = a later attempt of the same command succeeded; unrecovered groups are the time sinks worth a root-cause fix."
    >
      <ChartState
        loading={failures.loading}
        stale={failures.isStale}
        onRetry={failures.reload}
        error={failures.error}
        denied={failures.denied}
        deniedPermission={failures.deniedPermission}
        empty={!failures.loading && (f?.failures ?? []).length === 0}
        emptyHint="No failures captured in the last 7 days."
      >
        <Table
          minWidth={640}
          head={
            <tr className="text-left">
              <th className="pb-1.5 pr-3 font-semibold">Command</th>
              <th className="pb-1.5 pr-3 font-semibold">Fails</th>
              <th className="pb-1.5 pr-3 font-semibold">Outcome</th>
              <th className="pb-1.5 pr-3 font-semibold">Project</th>
              <th className="pb-1.5 font-semibold">Last session</th>
            </tr>
          }
        >
          {(f?.failures ?? []).map((g) => (
            <tr key={g.command + g.last_at} className="border-t border-line-1">
              <td className="max-w-[280px] py-1.5 pr-3">
                <Tooltip
                  content={
                    <span className="whitespace-pre-wrap break-all">
                      {g.error_message
                        ? `${g.command}\n\n${g.error_category || "error"}: ${g.error_message}`
                        : g.command}
                    </span>
                  }
                  maxWidth={460}
                >
                  <code className="block cursor-help truncate font-mono text-fg-1">
                    {g.command}
                  </code>
                </Tooltip>
              </td>
              <td className="py-1.5 pr-3 text-fg-2">
                {g.fails}
                {g.retries > 0 && (
                  <span className="text-fg-4"> (+{g.retries} retries)</span>
                )}
              </td>
              <td className="py-1.5 pr-3">
                {g.recovered ? (
                  <Pill variant="success">recovered</Pill>
                ) : (
                  <Pill variant="warn">unrecovered</Pill>
                )}
              </td>
              <td className="max-w-[200px] py-1.5 pr-3 text-fg-3">
                {g.project ? (
                  <TruncatedPath value={g.project} className="text-[11px]" />
                ) : (
                  "-"
                )}
              </td>
              <td className="py-1.5">
                <Link
                  to={`/sessions?session=${encodeURIComponent(g.session_id)}`}
                  className="text-accent hover:underline"
                >
                  open
                </Link>
              </td>
            </tr>
          ))}
        </Table>
        {f && f.total > f.failures.length && (
          <p className="mt-2 text-[11px] text-fg-3">
            {f.total} failure events total in the window; showing the{" "}
            {f.failures.length} most recent command groups.
          </p>
        )}
      </ChartState>
    </ChartShell>
  );
}
