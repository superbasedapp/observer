import { useEffect, useMemo, useState } from "react";
import { Button, EntityMultiPicker, Modal, type EntityMultiPickerOption } from "@/components/primitives";
import { useApi } from "@/lib/useApi";
import { pickerProjects, type SecurityProject } from "@/lib/codeSecurity";
import { stepUnavailable, unavailableStepFix, unavailableStepWhy, unavailableStepsLine } from "@/lib/scannerProblems";
import { FixActions } from "@/components/security/FixActions";
import {
  NO_PROJECT_WORDS,
  SCAN_ONLINE_KEY,
  SCAN_STEPS_KEY,
  defaultSteps,
  onlineFixLabel,
  onlineOption,
  parseRemembered,
  parseRememberedOnline,
  scanChoiceProblem,
  scanStartBody,
  scanStepReasonWords,
  startLabel,
  stepInfo,
} from "@/lib/scanSteps";
import type { ScanFolderPartOf, SecurityScan } from "./useSecurityScan";

// ScanDialog is where a scan is chosen: which projects (all active ones, or a
// picked set) and which scanners. A scanner that is not ready is listed with
// the reason and a way to set it up. A scanner nobody can set up here (the
// organization blocks its install on this managed machine, or it is not in
// this build or for this platform: lib/scannerProblems stepUnavailable) is
// not offered at all; all of them fold into one line whose "Why?" opens
// their reasons (audit P3-10), so "Set up in Scanners" shows only where
// setting up is possible. The last scanner choice is remembered in this
// browser. While a scan runs the dialog says so and offers Cancel.
//
// The project picker lists the projects with a folder on this machine
// (lib/codeSecurity pickerProjects; the path beside a shared name). "Scan a
// folder" names any folder, which need not be a project yet (no AI tool has
// had a session in it): the daemon checks it as it checks a New Terminal
// folder and records it as a project, so the scan is listed on every page.
// It suggests the folders New Terminal offers (the launch allow-list) and the
// known projects. With nothing to scan the button is disabled and says why.
//
// Under the dependency scanner, "Also check online" (decision P-1 of
// docs/plans/dashboard-cli-parity-plan-2026-11-06.md; the CLI's `observer
// security scan --online`): what it sends is stated beside it, and while the
// online gate is closed (online checks off, or their disclosure not
// accepted) it is disabled with why and a link to Scanners > Package checks,
// where that consent is given. The choice is remembered like the scanners.

function readRemembered(): string[] | null {
  try {
    return parseRemembered(window.localStorage.getItem(SCAN_STEPS_KEY));
  } catch {
    return null;
  }
}

function remember(ids: string[]) {
  try {
    window.localStorage.setItem(SCAN_STEPS_KEY, JSON.stringify(ids));
  } catch {
    // Storage can be blocked; the choice is just not remembered.
  }
}

function readRememberedOnline(): boolean {
  try {
    return parseRememberedOnline(window.localStorage.getItem(SCAN_ONLINE_KEY));
  } catch {
    return false;
  }
}

function rememberOnline(on: boolean) {
  try {
    window.localStorage.setItem(SCAN_ONLINE_KEY, on ? "true" : "false");
  } catch {
    // Storage can be blocked; the choice is just not remembered.
  }
}

/** projectOptions lists the pickable projects, active first, then idle ones. */
function projectOptions(projects: SecurityProject[]): EntityMultiPickerOption[] {
  return pickerProjects(projects).map((p) => ({ id: p.project_root_hash, label: p.label, group: p.active ? "Active" : "Idle" }));
}

export function ScanDialog({
  open,
  onClose,
  scan,
  projects,
  initialProjects,
  onOpenScanners,
}: {
  open: boolean;
  onClose: () => void;
  scan: SecurityScan;
  projects: SecurityProject[];
  initialProjects?: string[];
  onOpenScanners?: () => void;
}) {
  const steps = scan.view?.steps ?? [];
  const ready = useMemo(() => steps.filter((s) => s.ready).map((s) => s.id), [steps]);
  // Scanners nobody can set up here: one folded line, not one row each.
  const unavailable = useMemo(() => steps.filter((s) => stepUnavailable(s, steps)), [steps]);
  const offered = useMemo(() => steps.filter((s) => !stepUnavailable(s, steps)), [steps]);
  const activeCount = projects.filter((p) => p.active).length;
  const options = useMemo(() => projectOptions(projects), [projects]);

  const [mode, setMode] = useState<"all" | "choose" | "folder">("all");
  const [picked, setPicked] = useState<string[]>([]);
  const [folder, setFolder] = useState("");
  // The folders New Terminal offers, as suggestions for "Scan a folder".
  const launchMeta = useApi<{ allowed_project_roots?: string[] }>(open ? "/api/terminal/sessions" : null);
  const folderHints = useMemo(() => {
    const out = new Set<string>(launchMeta.data?.allowed_project_roots ?? []);
    for (const p of projects) if (p.root_path) out.add(p.root_path);
    return [...out].sort();
  }, [launchMeta.data, projects]);
  // null: the default choice (remembered, else every ready step).
  const [chosen, setChosen] = useState<string[] | null>(null);
  // null: the remembered online choice (off when none).
  const [wantOnline, setWantOnline] = useState<boolean | null>(null);
  const [problem, setProblem] = useState("");
  // The named folder is part of a project: the dialog offers that project.
  const [partOf, setPartOf] = useState<ScanFolderPartOf | null>(null);

  const initialKey = (initialProjects ?? []).join(",");
  useEffect(() => {
    if (!open) return;
    const init = initialKey ? initialKey.split(",") : [];
    setMode(init.length > 0 ? "choose" : activeCount === 0 ? "folder" : "all");
    setPicked(init);
    setFolder("");
    setPartOf(null);
    setChosen(null);
    setWantOnline(null);
    setProblem("");
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the mode is chosen once, when the dialog opens
  }, [open, initialKey]);

  const effective = chosen ?? defaultSteps(steps, readRemembered());
  const projectCount = mode === "all" ? activeCount : mode === "folder" ? (folder.trim() ? 1 : 0) : picked.length;
  const online = onlineOption({
    online: scan.view?.online,
    chosen: effective.filter((id) => ready.includes(id)),
    wanted: wantOnline ?? readRememberedOnline(),
  });

  function toggle(id: string, on: boolean) {
    const base = chosen ?? effective;
    setChosen(on ? [...base.filter((x) => x !== id), id] : base.filter((x) => x !== id));
    setProblem("");
  }

  async function begin(folderOverride?: string) {
    const msg = scanChoiceProblem({ projectCount, stepCount: effective.length, readyCount: ready.length });
    if (msg) {
      setProblem(msg);
      return;
    }
    // Keep the node's own step order.
    const ordered = ready.filter((id) => effective.includes(id));
    remember(ordered);
    if (online.enabled) rememberOnline(online.checked);
    const answer = await scan.start(
      scanStartBody({
        all: mode === "all",
        projects: picked,
        chosen: ordered,
        ready,
        online: online.enabled && online.checked,
        folder: mode === "folder" ? (folderOverride ?? folder).trim() : undefined,
      }),
    );
    if (answer) {
      setPartOf(answer);
      return;
    }
    onClose();
  }

  if (scan.running) {
    return (
      <Modal
        open={open}
        onClose={onClose}
        title="Scan"
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={onClose}>
              Close
            </Button>
            <Button variant="danger-outline" onClick={() => void scan.cancel()} disabled={scan.sending}>
              Cancel scan
            </Button>
          </div>
        }
      >
        <p className="m-0 text-[13px] text-fg-1" data-testid="scan-dialog-running">
          A scan is running. Progress shows under the page header. You can start another when it ends.
        </p>
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Scan projects"
      subtitle="Pick what to scan and which scanners to run."
      width={560}
      footer={
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            loading={scan.sending}
            disabled={projectCount === 0}
            title={projectCount === 0 ? NO_PROJECT_WORDS : undefined}
            onClick={() => void begin()}
          >
            {startLabel(projectCount, effective.length)}
          </Button>
        </div>
      }
    >
      <div className="space-y-5 text-[12.5px]" data-testid="scan-dialog">
        <section aria-labelledby="scan-dialog-projects" className="space-y-2">
          <h3 id="scan-dialog-projects" className="m-0 text-[12.5px] font-medium text-fg-1">
            Projects
          </h3>
          <label className="flex items-center gap-2 text-fg-1">
            <input
              type="radio"
              name="scan-dialog-mode"
              checked={mode === "all"}
              onChange={() => {
                setMode("all");
                setProblem("");
              }}
            />
            {`All active projects (${activeCount})`}
          </label>
          <label className="flex items-center gap-2 text-fg-1">
            <input
              type="radio"
              name="scan-dialog-mode"
              checked={mode === "choose"}
              onChange={() => {
                setMode("choose");
                setProblem("");
              }}
            />
            Choose projects
          </label>
          {mode === "choose" && (
            <EntityMultiPicker
              options={options}
              value={picked}
              onChange={(v) => {
                setPicked(v);
                setProblem("");
              }}
              placeholder="Search projects"
              ariaLabel="Projects to scan"
              hideIds
              emptyHint="No project matches. Pick Scan a folder to scan a folder that is no project yet."
            />
          )}
          <label className="flex items-center gap-2 text-fg-1">
            <input
              type="radio"
              name="scan-dialog-mode"
              checked={mode === "folder"}
              onChange={() => {
                setMode("folder");
                setProblem("");
              }}
            />
            Scan a folder
          </label>
          {mode === "folder" && (
            <div className="space-y-1 pl-6">
              <input
                type="text"
                value={folder}
                onChange={(e) => {
                  setFolder(e.target.value);
                  setProblem("");
                  setPartOf(null);
                }}
                list="scan-dialog-folders"
                placeholder="/path/to/your/project"
                aria-label="Folder to scan"
                data-testid="scan-dialog-folder"
                className="w-full rounded-2 border border-line-2 bg-bg-0 px-2 py-1.5 font-mono text-[12px] text-fg-1"
              />
              {partOf && (
                <p className="m-0 flex flex-wrap items-center gap-2 text-[12px] text-fg-1" data-testid="scan-dialog-part-of">
                  <span>{partOf.words}</span>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={scan.sending}
                    onClick={() => {
                      setFolder(partOf.root);
                      setPartOf(null);
                      void begin(partOf.root);
                    }}
                  >
                    {`Scan ${partOf.name}`}
                  </Button>
                </p>
              )}
              <datalist id="scan-dialog-folders">
                {folderHints.map((f) => (
                  <option key={f} value={f} />
                ))}
              </datalist>
              <p className="m-0 text-[11.5px] text-fg-3">
                Any folder inside your home folder or one the launch policy allows; it need not have had an AI tool session. Observer records it as a
                project, so this scan shows on every page.
              </p>
            </div>
          )}
          {projectCount === 0 && (
            <p className="m-0 text-[11.5px] text-warn" data-testid="scan-dialog-no-project">
              {NO_PROJECT_WORDS}
            </p>
          )}
        </section>

        <section aria-labelledby="scan-dialog-scanners" className="space-y-2">
          <h3 id="scan-dialog-scanners" className="m-0 text-[12.5px] font-medium text-fg-1">
            Scanners
          </h3>
          {steps.length === 0 && <p className="m-0 text-fg-3">No scanner list yet.</p>}
          <ul className="m-0 list-none space-y-2 p-0">
            {offered.map((s) => {
              const info = stepInfo(s.id, s.label);
              const checked = s.ready && effective.includes(s.id);
              return (
                <li key={s.id} className="min-w-0">
                  <label className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={checked}
                      disabled={!s.ready}
                      onChange={(e) => toggle(s.id, e.target.checked)}
                      aria-describedby={`scan-step-${s.id}`}
                    />
                    <span className="min-w-0">
                      <span className={s.ready ? "text-fg-1" : "text-fg-3"}>{s.label}</span>
                      <span id={`scan-step-${s.id}`} className="block text-fg-3">
                        {info.description}
                        {!s.ready && ` · Not ready: ${scanStepReasonWords(s.reason) || "off"}`}
                      </span>
                    </span>
                  </label>
                  {!s.ready && onOpenScanners && (
                    <button
                      type="button"
                      className="ml-6 mt-0.5 text-accent hover:text-accent-strong hover:underline"
                      onClick={() => {
                        onClose();
                        onOpenScanners();
                      }}
                    >
                      Set up in Scanners
                    </button>
                  )}
                  {online.show && s.id === scan.view?.online?.step && (
                    <div className="ml-6 mt-1.5 space-y-1" data-testid="scan-dialog-online">
                      <label className="flex items-start gap-2">
                        <input
                          type="checkbox"
                          className="mt-0.5"
                          checked={online.checked}
                          disabled={!online.enabled}
                          onChange={(e) => {
                            setWantOnline(e.target.checked);
                            setProblem("");
                          }}
                          aria-describedby="scan-dialog-online-sends"
                        />
                        <span className="min-w-0">
                          <span className={online.enabled ? "text-fg-1" : "text-fg-3"}>Also check online</span>
                          <span id="scan-dialog-online-sends" className="block text-fg-3">
                            {online.sends}
                            {!online.enabled && ` Not available: ${online.blocked}.`}
                          </span>
                        </span>
                      </label>
                      {!online.enabled && online.fix === "none" && (
                        <FixActions family="online" code={scan.view?.online?.reason} showWords={false} className="ml-6" />
                      )}
                      {!online.enabled && onOpenScanners && onlineFixLabel(online.fix) && (
                        <button
                          type="button"
                          className="ml-6 text-accent hover:text-accent-strong hover:underline"
                          onClick={() => {
                            onClose();
                            onOpenScanners();
                          }}
                        >
                          {onlineFixLabel(online.fix)}
                        </button>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          {unavailable.length > 0 && (
            <details className="text-fg-3" data-testid="scan-dialog-unavailable">
              <summary className="cursor-pointer">
                {unavailableStepsLine(unavailable.length, steps)}. <span className="text-accent hover:underline">Why?</span>
              </summary>
              <ul className="mb-0 ml-4 mt-1 list-disc space-y-0.5 pl-2">
                {unavailable.map((s) => {
                  const fix = unavailableStepFix(s, steps);
                  return (
                    <li key={s.id}>
                      <span className="text-fg-2">{s.label}</span>: {unavailableStepWhy(s, steps)}
                      {fix?.block ? (
                        <FixActions family="engine" code={fix.block.code} subject={s.label} showWords={false} className="ml-1 inline-flex" />
                      ) : fix?.action && onOpenScanners ? (
                        <button
                          type="button"
                          className="ml-2 text-accent hover:text-accent-strong hover:underline"
                          onClick={() => {
                            onClose();
                            onOpenScanners();
                          }}
                        >
                          {fix.action.label}
                        </button>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </details>
          )}
        </section>

        {problem && (
          <p role="alert" className="m-0 text-danger" data-testid="scan-dialog-problem">
            {problem}
            {ready.length === 0 && onOpenScanners && (
              <button
                type="button"
                className="ml-2 text-accent hover:text-accent-strong hover:underline"
                onClick={() => {
                  onClose();
                  onOpenScanners();
                }}
              >
                Set up scanning
              </button>
            )}
          </p>
        )}
      </div>
    </Modal>
  );
}
