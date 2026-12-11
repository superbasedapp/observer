import { useState } from "react";
import { Eye, FilePlus2, FileX2 } from "lucide-react";
import { Button, ConfirmButton, Input, Select } from "@/components/primitives";
import { apiReason } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import {
  CLOUD_SESSION_AGENTS_PATH,
  CLOUD_SESSION_INIT_PATH,
  CLOUD_SESSION_REMOVE_PATH,
  postSandboxTwin,
  type CloudSessionChoices,
  type CloudSessionRepoReply,
} from "@/lib/cliTwinsSandbox";

// CloudSessionRepoCard - Settings > Connected tools > "Cloud agent setup":
// the web twin of `observer cloud-session init` and `observer cloud-session
// remove`. It writes (or takes out) the repository files that run Observer in
// a cloud agent's sandbox: the agent's hooks, a setup script that installs a
// pinned, verified observer, and the setup step. Preview shows the diff and
// writes nothing (--dry-run); you review and commit the files yourself. No
// token is ever written into the repository. Only a person runs it: the files
// carry the sandbox gate, so the daemon refuses a request an AI agent sent.

export function CloudSessionRepoCard() {
  const choices = useApi<CloudSessionChoices>(CLOUD_SESSION_AGENTS_PATH);
  const [agent, setAgent] = useState("");
  const [repo, setRepo] = useState("");
  const [destination, setDestination] = useState("org");
  const [url, setUrl] = useState("");
  const [share, setShare] = useState("");
  const [installSource, setInstallSource] = useState("npm");
  const [guard, setGuard] = useState(false);
  const [guardMode, setGuardMode] = useState("enforce");
  const [mcp, setMcp] = useState(false);
  const [codeintel, setCodeintel] = useState(false);
  const [otel, setOtel] = useState(false);
  const [reformat, setReformat] = useState(false);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [output, setOutput] = useState("");
  if (!choices.data) return null;
  const c = choices.data;
  const pickedAgent = agent || c.agents[0] || "";
  const ready = pickedAgent !== "" && repo.trim() !== "";

  async function init(dryRun: boolean) {
    setBusy(dryRun ? "preview" : "write");
    setErr("");
    try {
      const out = await postSandboxTwin<CloudSessionRepoReply>(CLOUD_SESSION_INIT_PATH, {
        agent: pickedAgent,
        repo: repo.trim(),
        destination,
        url: url.trim(),
        share,
        install_source: installSource,
        guard,
        guard_mode: guardMode,
        mcp,
        codeintel: mcp && codeintel,
        otel_loopback: otel,
        reformat,
        dry_run: dryRun,
      });
      setOutput(out.output);
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  async function remove(dryRun: boolean) {
    setBusy(dryRun ? "remove-preview" : "remove");
    setErr("");
    try {
      const out = await postSandboxTwin<CloudSessionRepoReply>(CLOUD_SESSION_REMOVE_PATH, { agent: pickedAgent, repo: repo.trim(), dry_run: dryRun });
      setOutput(out.output);
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  const check = (label: string, on: boolean, set: (v: boolean) => void, disabled = false) => (
    <label className="flex items-center gap-1.5 text-[11.5px] text-fg-2">
      <input type="checkbox" checked={on} disabled={disabled} onChange={(e) => set(e.target.checked)} />
      {label}
    </label>
  );

  return (
    <div id="cloud-session-repo" className="mt-3 rounded-2 border border-line-2 bg-bg-3/40 px-3 py-3" data-testid="cloud-session-repo-card">
      <div className="text-[12.5px] font-semibold text-fg-1">Cloud agent setup</div>
      <p className="mt-0.5 text-[11px] text-fg-3">
        Writes the files that run Observer in a cloud agent&apos;s sandbox into a repository on this machine: the agent&apos;s hooks, a pinned setup
        script and its setup step. Preview first; then review the files with git diff and commit them. No token goes into the repository.
      </p>
      <div className="mt-2 flex flex-wrap items-end gap-2">
        <Select label="Agent" value={pickedAgent} options={c.agents} onChange={(e) => setAgent(e.target.value)} className="w-40" />
        <Input label="Repository (absolute path)" value={repo} mono placeholder="/home/me/project" onChange={(e) => setRepo(e.target.value)} className="w-72" />
        <Select label="Sends to" value={destination} options={c.destinations} onChange={(e) => setDestination(e.target.value)} className="w-28" />
        <Input label="Destination URL (optional)" value={url} mono onChange={(e) => setUrl(e.target.value)} className="w-64" />
        <Select
          label="What it ships"
          value={share}
          options={[{ value: "", label: "(default for the destination)" }, ...c.shares]}
          onChange={(e) => setShare(e.target.value)}
          className="w-52"
        />
        <Select label="Install from" value={installSource} options={c.install_sources} onChange={(e) => setInstallSource(e.target.value)} className="w-28" />
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        {check("Commit the guard policy and gate hooks", guard, setGuard)}
        {guard && <Select aria-label="Guard mode" value={guardMode} options={c.guard_modes} onChange={(e) => setGuardMode(e.target.value)} className="w-28" />}
        {check("Register Observer's MCP server", mcp, setMcp)}
        {check("Index the code during setup", codeintel, setCodeintel, !mcp)}
        {check("Loopback OTLP receiver", otel, setOtel)}
        {check("Allow reformatting a shared settings file", reformat, setReformat)}
      </div>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button size="sm" variant="secondary" iconLeft={Eye} loading={busy === "preview"} disabled={!ready || busy !== ""} onClick={() => void init(true)}>
          Preview
        </Button>
        <ConfirmButton
          size="sm"
          variant="primary"
          iconLeft={FilePlus2}
          loading={busy === "write"}
          disabled={!ready || busy !== ""}
          confirmLabel="Write files?"
          armedNote="Writes the files into the repository. Review them with git diff before you commit."
          onConfirm={() => void init(false)}
        >
          Write files
        </ConfirmButton>
        <Button size="sm" variant="secondary" iconLeft={Eye} loading={busy === "remove-preview"} disabled={!ready || busy !== ""} onClick={() => void remove(true)}>
          Preview removal
        </Button>
        <ConfirmButton
          size="sm"
          variant="danger-outline"
          iconLeft={FileX2}
          loading={busy === "remove"}
          disabled={!ready || busy !== ""}
          confirmLabel="Remove files?"
          armedNote="Takes out exactly what setup added for this agent; files edited since are kept."
          onConfirm={() => void remove(false)}
        >
          Remove
        </ConfirmButton>
      </div>
      {err && <p className="mt-2 whitespace-pre-wrap text-[11.5px] text-danger">{err}</p>}
      {output && <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap rounded-2 bg-bg-2 p-2 font-mono text-[11px] text-fg-2">{output}</pre>}
    </div>
  );
}
