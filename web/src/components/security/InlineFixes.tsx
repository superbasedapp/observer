import { useState } from "react";
import { Button } from "@/components/primitives";
import { GatedLink } from "@/components/GatedLink";
import { fetchJSON } from "@/lib/api";
import { putConfigKeys } from "@/lib/configKeysPut";
import { getByFieldPath, type ConfigKeyPatch, type ConfigKeysResponse } from "@/lib/configSchema";
import { CODEINTEL_ENABLED_KEY, codeIntelState, type CodeIntelState } from "@/lib/codeIntelToggle";
import { markRestartPending, RESTART_HINT } from "@/lib/restartPending";
import { settingKeyHref } from "@/lib/codeSecurityFixes";
import { useApi } from "@/lib/useApi";
import type { ConfigResponse } from "@/lib/types";

// InlineFixes are the fixes a Code security line can make in place, with no
// trip to another page (docs/app-design-system.md "Every reason links to its
// fix"): turn the sandbox on (the same save as Terminals, Settings, which
// binds on the next launch with no restart), turn code intelligence on (the
// same one-key write as Settings, Intelligence) and choose the sorting model
// (the [observability.judge] model and address). Each reports back with
// onDone so the line around it reads again.
//
// Working surface: calm register, zero delight elements.

type SandboxConfigRead = {
  config_etag?: string;
  confirm_token?: string;
  config_writable?: boolean;
  sandbox?: Record<string, unknown> & { enabled?: boolean };
};

/** TurnOnSandboxButton turns on sandboxed terminals on this machine. */
export function TurnOnSandboxButton({ onDone }: { onDone?: () => void }) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  async function turnOn() {
    setBusy(true);
    setErr(null);
    try {
      const cur = await fetchJSON<SandboxConfigRead>("/api/terminal/sandbox/config");
      if (!cur.sandbox) throw new Error("the sandbox settings could not be read");
      if (cur.config_writable === false) throw new Error("this machine's settings file cannot be written here");
      await fetchJSON(
        "/api/terminal/sandbox/config",
        { base_etag: cur.config_etag ?? "" },
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", "X-Observer-Confirm": cur.confirm_token ?? "" },
          body: JSON.stringify({ ...cur.sandbox, enabled: true }),
        },
      );
      onDone?.();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button size="sm" variant="secondary" loading={busy} onClick={() => void turnOn()} data-testid="fix-sandbox-on">
        Turn on the sandbox
      </Button>
      {err && (
        <span role="alert" className="text-danger">
          {`Not turned on: ${err}.`}
        </span>
      )}
    </span>
  );
}

/** useCodeIntelState reads whether code intelligence is on (one GET /api/config). */
export function useCodeIntelState(): { state: CodeIntelState; config: ConfigResponse | null; reload: () => void } {
  const cfg = useApi<ConfigResponse>("/api/config");
  return { state: codeIntelState(cfg.data?.config), config: cfg.data ?? null, reload: cfg.reload };
}

/** TurnOnCodeIntelButton sets codeintel.enabled = true (indexing starts after a restart). */
export function TurnOnCodeIntelButton({ onDone }: { onDone?: () => void }) {
  const { state, config } = useCodeIntelState();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  async function turnOn() {
    if (!config) return;
    setBusy(true);
    setErr(null);
    try {
      const patch: ConfigKeyPatch[] = [{ key: CODEINTEL_ENABLED_KEY, value: true, was: false }];
      await putConfigKeys(config, patch, true);
      const out = await putConfigKeys<ConfigKeysResponse>(config, patch, false);
      if (out.restart_required_keys.length > 0) markRestartPending("intelligence", out.restart_required_keys);
      setDone(true);
      onDone?.();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  if (done || state === "on") {
    return <span className="text-fg-2">{`Code intelligence is on. Indexing starts after a daemon restart: ${RESTART_HINT}; then scan again.`}</span>;
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button size="sm" variant="secondary" loading={busy} disabled={!config || state !== "off"} onClick={() => void turnOn()} data-testid="fix-codeintel-on">
        Turn on code intelligence
      </Button>
      {err && (
        <span role="alert" className="text-danger">
          {`Not turned on: ${err}.`}
        </span>
      )}
    </span>
  );
}

const JUDGE_MODEL_KEY = "observability.judge.model";
const JUDGE_URL_KEY = "observability.judge.base_url";

/** JudgeModelForm chooses the model that sorts findings ([observability.judge]). */
export function JudgeModelForm({ onDone, localOnly = false }: { onDone?: () => void; localOnly?: boolean }) {
  const cfg = useApi<ConfigResponse>("/api/config");
  const config = cfg.data ?? null;
  const curModel = String(getByFieldPath(config?.config, "Observability.Judge.Model") ?? "");
  const curURL = String(getByFieldPath(config?.config, "Observability.Judge.BaseURL") ?? "");
  const [model, setModel] = useState<string | null>(null);
  const [url, setURL] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const m = model ?? curModel;
  const u = url ?? curURL;
  async function save() {
    if (!config) return;
    setBusy(true);
    setErr(null);
    try {
      const patches: ConfigKeyPatch[] = [];
      if (m.trim() !== curModel) patches.push({ key: JUDGE_MODEL_KEY, value: m.trim(), was: curModel });
      if (u.trim() !== curURL) patches.push({ key: JUDGE_URL_KEY, value: u.trim(), was: curURL });
      if (patches.length > 0) {
        await putConfigKeys(config, patches, true);
        await putConfigKeys<ConfigKeysResponse>(config, patches, false);
      }
      cfg.reload();
      onDone?.();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }
  const field = "w-full rounded-2 border border-line-2 bg-bg-0 px-2 py-1 font-mono text-[12px] text-fg-1";
  return (
    <form
      className="space-y-2 rounded-2 border border-line-2 bg-bg-1 p-3"
      data-testid="fix-judge-form"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <label className="block space-y-0.5">
        <span className="text-[11.5px] text-fg-2">Model</span>
        <input
          type="text"
          className={field}
          value={m}
          onChange={(e) => setModel(e.target.value)}
          placeholder="for example qwen2.5-coder:7b"
          spellCheck={false}
          data-testid="fix-judge-model"
        />
      </label>
      <label className="block space-y-0.5">
        <span className="text-[11.5px] text-fg-2">Address (OpenAI-compatible)</span>
        <input
          type="text"
          className={field}
          value={u}
          onChange={(e) => setURL(e.target.value)}
          placeholder="http://127.0.0.1:11434/v1 for a model on this machine"
          spellCheck={false}
          data-testid="fix-judge-url"
        />
      </label>
      <p className="m-0 text-[11px] text-fg-3">
        {localOnly
          ? "This project's code may go only to a model on this machine: use a loopback address (127.0.0.1 or localhost)."
          : "Empty uses OpenRouter. A model on this machine needs no key."}{" "}
        A model elsewhere reads its key from an environment variable on this machine; Observer never asks for the key here.{" "}
        <GatedLink to={settingKeyHref("observability", "observability.judge.api_key_env")} className="text-accent underline decoration-dotted underline-offset-2">
          Key variable and other model settings
        </GatedLink>
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" size="sm" variant="primary" loading={busy} disabled={!config || m.trim() === ""} data-testid="fix-judge-save">
          Save model
        </Button>
        {err && (
          <span role="alert" className="text-danger">
            {`Not saved: ${err}.`}
          </span>
        )}
      </div>
    </form>
  );
}
