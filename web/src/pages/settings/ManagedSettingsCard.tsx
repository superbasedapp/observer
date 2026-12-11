import { useState } from "react";
import { Download } from "lucide-react";
import { Button, Card, Input, Select } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import { MANAGED_PROVIDERS, ORG_MANAGED_SETTINGS_PATH, type ManagedSettingsReply } from "@/lib/cliTwinsMisc";

// ManagedSettingsCard - Settings > Enrolment "Fleet config files": the web
// twin of `observer org emit-managed-settings` (T18.3). An admin generates
// the managed-config files that point an AI tool fleet at this Observer
// install, then copies or downloads them. The route runs the verb itself with
// the options below (it prints; it never writes a file). Rarer options
// (Claude Desktop's gateway route, IBM Bob's hook binaries) stay on the
// command line.

type Opt = { key: string; label: string; providers: string[] };

const SWITCHES: Opt[] = [
  { key: "no_mcp", label: "Leave out the MCP pin", providers: ["claude-code", "codex", "cortex-code"] },
  { key: "exclusive_mcp", label: "Take exclusive MCP control (the managed MCP file)", providers: ["claude-code"] },
  { key: "no_telemetry", label: "Leave out the telemetry block", providers: ["claude-code"] },
  { key: "no_proxy_route", label: "Leave out the proxy route", providers: ["codex"] },
  { key: "enforce_managed_hooks", label: "Enforce managed hooks only", providers: ["codex"] },
  { key: "enforce_proxy_provider", label: "Enforce the proxy as model provider", providers: ["codex"] },
  { key: "print_mdm_base64", label: "Also print the Codex requirements file as MDM base64", providers: ["codex"] },
  { key: "include_content", label: "Export prompts and responses", providers: ["ibm-bob"] },
  { key: "all_os", label: "Every OS", providers: ["cursor", "devin"] },
];

export function ManagedSettingsCard() {
  const [provider, setProvider] = useState<string>("claude-code");
  const [scope, setScope] = useState("file");
  const [targetOS, setTargetOS] = useState("");
  const [gateway, setGateway] = useState("");
  const [on, setOn] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [out, setOut] = useState<ManagedSettingsReply | null>(null);

  const switches = SWITCHES.filter((s) => s.providers.includes(provider));

  async function generate() {
    setBusy(true);
    setErr("");
    setOut(null);
    const q: Record<string, string> = { provider, scope };
    if (targetOS) q.target_os = targetOS;
    if (gateway.trim()) q.gateway_base_url = gateway.trim();
    for (const s of switches) if (on[s.key]) q[s.key] = "true";
    try {
      setOut(await fetchJSON<ManagedSettingsReply>(ORG_MANAGED_SETTINGS_PATH, q));
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy(false);
    }
  }

  function download(name: string, content: string) {
    const blob = new Blob([content], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name.split(" ")[0];
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <Card
      id="settings-managed-settings"
      title="Fleet config files"
      sub="Generate the managed settings an admin deploys so an AI tool fleet reports to this Observer install. Nothing is written here; copy or download the files."
    >
      <div className="space-y-3 text-[12px]">
        <div className="grid gap-2 sm:grid-cols-3">
          <Select label="AI tool" value={provider} onChange={(e) => setProvider(e.target.value)} options={[...MANAGED_PROVIDERS]} />
          <Select
            label="Deploy target"
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            options={[
              { value: "file", label: "One machine (file)" },
              { value: "server", label: "Admin console or MDM" },
            ]}
          />
          <Select
            label="Machines' OS"
            value={targetOS}
            onChange={(e) => setTargetOS(e.target.value)}
            options={[
              { value: "", label: "Same as this machine" },
              { value: "linux", label: "Linux" },
              { value: "darwin", label: "macOS" },
              { value: "windows", label: "Windows" },
            ]}
          />
        </div>
        {["claude-code", "codex", "claude-desktop"].includes(provider) && (
          <Input
            label="AI gateway base URL (optional)"
            placeholder="https://gateway.example.com"
            value={gateway}
            onChange={(e) => setGateway(e.target.value)}
            mono
          />
        )}
        {switches.length > 0 && (
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {switches.map((s) => (
              <label key={s.key} className="inline-flex items-center gap-1.5 text-fg-2">
                <input type="checkbox" checked={!!on[s.key]} onChange={(e) => setOn({ ...on, [s.key]: e.target.checked })} />
                {s.label}
              </label>
            ))}
          </div>
        )}
        <Button size="sm" variant="primary" loading={busy} onClick={() => void generate()}>
          Generate
        </Button>
        {err && (
          <p role="alert" className="text-danger">
            {err}
          </p>
        )}
        {out &&
          out.files.map((f) => (
            <div key={f.name} className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <code className="break-all font-mono text-[11px] text-fg-1">{f.name}</code>
                <Button size="sm" variant="ghost" iconLeft={Download} onClick={() => download(f.name, f.content)}>
                  Download
                </Button>
              </div>
              <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-2 bg-bg-3 p-2 font-mono text-[10.5px] text-fg-2">
                {f.content}
              </pre>
            </div>
          ))}
        <p className="text-[11px] text-fg-3">
          The same on the command line, with every option: <code className="font-mono">observer org emit-managed-settings</code>.
        </p>
      </div>
    </Card>
  );
}
