import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { Button, Card, Select } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import { SERVICE_LOGS_PATH, SERVICE_STATUS_PATH, serviceManagerMissing, type ServiceCapture, type ServiceStatus } from "@/lib/cliTwinsMisc";

// ServiceStatusCard - Settings > Health "Background service": the web twin of
// `observer service status` and `observer service logs` (T18.3). Both are
// reads of this machine's service manager (systemd, or launchd on macOS) for
// the daemon's own unit. Logs are read once per click, never followed;
// `observer service logs -f` follows on the command line. Starting, stopping
// and restarting stay on the command line: this page is served by that
// daemon. A machine with no service manager Observer can use (a daemon
// started by hand, Windows outside WSL) is a normal state: the status read
// says so with the reason, and the card offers no logs (v1.49.2 N5).

const LINE_CHOICES = ["100", "200", "500", "1000"];

export function ServiceStatusCard() {
  const status = useApi<ServiceStatus>(SERVICE_STATUS_PATH);
  const missing = serviceManagerMissing(status.data);
  const [lines, setLines] = useState("200");
  const [logs, setLogs] = useState<ServiceCapture | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function readLogs() {
    setBusy(true);
    setErr("");
    try {
      setLogs(await fetchJSON<ServiceCapture>(SERVICE_LOGS_PATH, { lines }));
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      id="settings-service"
      title="Background service"
      sub="The service manager's view of the Observer daemon on this machine."
      actions={
        <Button size="sm" variant="ghost" iconLeft={RefreshCw} onClick={() => status.reload()}>
          Refresh
        </Button>
      }
    >
      <div className="space-y-3 text-[12px]">
        {status.error && <p className="text-fg-3">{apiReason(status.error)}</p>}
        {missing && (
          <div className="space-y-1">
            <p className="text-fg-2">The daemon does not run as a background service on this machine.</p>
            {status.data?.reason && (
              <pre className="whitespace-pre-wrap break-words rounded-2 bg-bg-3 p-2 font-mono text-[10.5px] text-fg-3">{status.data.reason}</pre>
            )}
          </div>
        )}
        {status.data && !missing && (
          <div className="space-y-1">
            <div className="text-[11px] text-fg-3">
              <code className="font-mono">{status.data.command}</code>
              {status.data.exit_code !== 0 && ` (exit ${status.data.exit_code})`}
            </div>
            <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-2 bg-bg-3 p-2 font-mono text-[10.5px] text-fg-2">
              {status.data.output || "(no output)"}
            </pre>
          </div>
        )}
        {!missing && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="w-28">
              <Select label="Log lines" value={lines} onChange={(e) => setLines(e.target.value)} options={LINE_CHOICES} />
            </div>
            <Button size="sm" variant="secondary" loading={busy} onClick={() => void readLogs()}>
              Show logs
            </Button>
          </div>
        )}
        {err && (
          <p role="alert" className="text-danger">
            {err}
          </p>
        )}
        {logs && (
          <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-2 bg-bg-3 p-2 font-mono text-[10.5px] text-fg-2">
            {logs.output || "(no log lines)"}
          </pre>
        )}
        <p className="text-[11px] text-fg-3">
          On the command line: <code className="font-mono">observer service status</code>, <code className="font-mono">observer service logs -f</code>.
        </p>
      </div>
    </Card>
  );
}
