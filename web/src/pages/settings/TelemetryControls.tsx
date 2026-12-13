// TelemetryControls - the rest of the `observer telemetry` verbs inside the
// Usage telemetry card (T18.3, Rahul 2026-12-07: anything done on the
// console can be done here too). Each control calls a daemon route that runs
// the CLI verb's own code (cmd/observer/telemetry_dashboard_ops.go):
//
//   sending loop on/off   POST /api/telemetry/enable | /api/telemetry/disable
//   server data           GET  /api/telemetry/data (?full=1)
//   delete server data    POST /api/telemetry/delete
//   new install id        POST /api/telemetry/reset-id
//   self-hosted reporter  POST /api/telemetry/register
//   prompt pattern scan   POST /api/telemetry/nudge-scan

import { useState, type ReactNode } from "react";
import { Database, KeyRound, RefreshCw, ScanSearch, Server, Trash2, type LucideIcon } from "lucide-react";
import { Button, ConfirmButton, Icon, Input, Toggle } from "@/components/primitives";
import { type TelemetrySettings } from "@/lib/telemetryApi";
import { telemetryPost } from "@/lib/telemetryWrite";

type Line = { tone: "success" | "danger" | "warn"; text: string } | null;

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** GET /api/telemetry/data: what the telemetry server holds for this machine. */
async function fetchTelemetryData(full: boolean): Promise<unknown> {
  const res = await fetch(full ? "/api/telemetry/data?full=1" : "/api/telemetry/data", { credentials: "same-origin" });
  const text = await res.text();
  let parsed: { data?: unknown; error?: string } | null = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null;
  }
  if (!res.ok) throw new Error(parsed?.error ?? (text.trim() || `Request failed (${res.status}).`));
  return parsed?.data;
}

function Output({ text }: { text: string }) {
  return (
    <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-2 border border-line-2 bg-bg-2 p-2 font-mono text-[11px] text-fg-2">
      {text}
    </pre>
  );
}

function Status({ line }: { line: Line }) {
  if (!line) return null;
  return (
    <p className={line.tone === "danger" ? "text-danger" : line.tone === "warn" ? "text-warn" : "text-success"} role="status">
      {line.text}
    </p>
  );
}

function Section({ icon, title, children }: { icon: LucideIcon; title: string; children: ReactNode }) {
  return (
    <div className="space-y-2 border-t border-line-1 pt-3">
      <div className="flex items-center gap-1.5 text-[12px] font-semibold text-fg-1">
        <Icon icon={icon} size="xs" />
        {title}
      </div>
      {children}
    </div>
  );
}

export function TelemetryControls({
  settings,
  readOnly,
  onChanged,
}: {
  settings: TelemetrySettings | null | undefined;
  readOnly: boolean;
  onChanged: () => void;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  const [line, setLine] = useState<Line>(null);
  const [data, setData] = useState<string | null>(null);
  const [full, setFull] = useState(false);
  const [code, setCode] = useState("");
  const [days, setDays] = useState("30");
  const [scan, setScan] = useState<string | null>(null);
  const s = settings;
  const locked = readOnly || busy !== null;

  const run = async (name: string, fn: () => Promise<string>) => {
    setBusy(name);
    setLine(null);
    try {
      const ok = await fn();
      setLine({ tone: "success", text: ok });
    } catch (e: unknown) {
      setLine({ tone: "danger", text: errText(e) });
    } finally {
      setBusy(null);
      onChanged();
    }
  };

  const setLoop = (on: boolean) =>
    run(on ? "enable" : "disable", async () => {
      await telemetryPost(on ? "/api/telemetry/enable" : "/api/telemetry/disable");
      return on ? "The sending loop is on." : "The sending loop is off. Nothing is sent until it is turned on again.";
    });

  const showData = () =>
    run("data", async () => {
      const d = await fetchTelemetryData(full);
      setData(typeof d === "string" ? d : JSON.stringify(d, null, 2));
      return "This is what the telemetry server holds for this machine.";
    });

  const deleteData = () =>
    run("delete", async () => {
      const out = await telemetryPost<{ still_on?: boolean }>("/api/telemetry/delete", { confirm: true });
      setData(null);
      return out.still_on
        ? "Deleted. Telemetry is still on, so the next batch starts a new record. Turn telemetry off above to stop sending."
        : "Deleted everything the telemetry server held for this machine.";
    });

  const resetID = () =>
    run("reset", async () => {
      const out = await telemetryPost<{ message: string }>("/api/telemetry/reset-id", { confirm: true });
      return out.message;
    });

  const register = () =>
    run("register", async () => {
      const out = await telemetryPost<{ message: string }>("/api/telemetry/register", { code: code.trim() });
      setCode("");
      return out.message;
    });

  const nudgeScan = (apply: boolean) =>
    run(apply ? "nudge-apply" : "nudge", async () => {
      const n = Number.parseInt(days, 10);
      const out = await telemetryPost<{ output: string }>("/api/telemetry/nudge-scan", {
        days: Number.isFinite(n) ? n : 30,
        apply,
      });
      setScan(out.output);
      return apply ? "Saved the suggestions to this machine's local rules." : "Scan done. Nothing was saved.";
    });

  return (
    <div className="space-y-3" data-testid="telemetry-controls">
      <Status line={line} />

      <Section icon={RefreshCw} title="Sending loop">
        <div className="flex flex-wrap items-center gap-2">
          <Toggle
            on={!!s?.enabled}
            disabled={locked || !s}
            onChange={(next) => void setLoop(next)}
            label={s?.enabled ? "On" : "Off"}
            ariaLabel="Telemetry sending loop"
          />
          <span className="text-fg-3">
            The second switch after the level above: with it off, the daemon sends nothing even when telemetry is on.
            Same as observer telemetry enable or disable.
          </span>
        </div>
      </Section>

      <Section icon={Database} title="Your data on the server">
        <p className="text-fg-3">
          See or delete what the telemetry server holds for this machine. This works with telemetry on or off.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" iconLeft={Database} disabled={locked} loading={busy === "data"} onClick={() => void showData()}>
            Show my data
          </Button>
          <label className="flex items-center gap-1 text-fg-3">
            <input type="checkbox" checked={full} onChange={(e) => setFull(e.target.checked)} disabled={locked} />
            Every stored event
          </label>
          <ConfirmButton
            size="sm"
            variant="secondary"
            armedVariant="danger"
            iconLeft={Trash2}
            disabled={locked}
            loading={busy === "delete"}
            confirmLabel="Delete it"
            armedNote="Deletes everything the telemetry server holds for this machine. This cannot be undone."
            onConfirm={() => void deleteData()}
          >
            Delete my data
          </ConfirmButton>
        </div>
        {data !== null && <Output text={data} />}
      </Section>

      <Section icon={KeyRound} title="Install id">
        <div className="flex flex-wrap items-center gap-2">
          <ConfirmButton
            size="sm"
            variant="secondary"
            armedVariant="danger"
            iconLeft={RefreshCw}
            disabled={locked}
            loading={busy === "reset"}
            confirmLabel="Make a new id"
            armedNote={
              s?.reporter
                ? "Rotates the install id. Earlier history is no longer tied to this machine, and you need to register with the reporter again."
                : "Revokes this machine's install on the server and replaces its device key, which also signs this machine out of cloud intelligence. Earlier history is no longer tied to this machine."
            }
            onConfirm={() => void resetID()}
          >
            New install id
          </ConfirmButton>
          <span className="text-fg-3">Same as observer telemetry reset-id.</span>
        </div>
      </Section>

      <Section icon={Server} title="Self-hosted reporter">
        <p className="text-fg-3">
          {s?.reporter
            ? "This machine is registered with a self-hosted reporter. To register again, make a new install id first."
            : "Only for a self-hosted reporter at the endpoint above. Paste the enrollment code its operator gave you."}
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <Input
            type="password"
            autoComplete="off"
            placeholder="Enrollment code"
            value={code}
            maxLength={512}
            disabled={locked}
            onChange={(e) => setCode(e.target.value)}
            className="w-64"
            aria-label="Enrollment code"
          />
          <Button size="sm" variant="secondary" disabled={locked || code.trim() === ""} loading={busy === "register"} onClick={() => void register()}>
            Register
          </Button>
        </div>
      </Section>

      <Section icon={ScanSearch} title="Prompt pattern scan">
        <p className="text-fg-3">
          Counts this machine's prompts that look like system nudges, so they are not counted as your own. It shows
          counts and short hashes only, never prompt text, and sends nothing.
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <Input
            type="number"
            min={1}
            max={3650}
            value={days}
            disabled={locked}
            onChange={(e) => setDays(e.target.value)}
            className="w-20"
            aria-label="Days to look back"
          />
          <span className="pb-1 text-fg-3">days</span>
          <Button size="sm" variant="secondary" iconLeft={ScanSearch} disabled={locked} loading={busy === "nudge"} onClick={() => void nudgeScan(false)}>
            Scan
          </Button>
          <ConfirmButton
            size="sm"
            variant="secondary"
            armedVariant="primary"
            disabled={locked || scan === null}
            loading={busy === "nudge-apply"}
            title={scan === null ? "Scan first to see the suggestions" : undefined}
            confirmLabel="Save them"
            armedNote="Saves the suggested tag names and hashes to this machine's local rules. The daemon uses them from its next start."
            onConfirm={() => void nudgeScan(true)}
          >
            Save suggestions
          </ConfirmButton>
        </div>
        {scan !== null && <Output text={scan} />}
      </Section>
    </div>
  );
}
