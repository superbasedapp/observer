// SandboxOCITools.tsx - the actions of the Container sandboxes panel in
// Terminals > Sandbox settings, beside the [terminal.sandbox.oci] editor: the
// web twins of `observer sandbox oci image pull|prune`, `sandbox oci
// forget-engine` and `sandbox oci devcontainer accept|revoke`. Each route
// runs the verb's own function with the daemon's config (refusals are the
// verb's). Accepting a repository's .devcontainer image is a trust decision:
// the page shows what it would allow first, the accept names the digest you
// saw, and an AI agent cannot send it.

import { useEffect, useRef, useState } from "react";
import { Download, Eraser, Eye, ShieldCheck, ShieldOff, Trash2 } from "lucide-react";
import { Button, ConfirmButton, Input, confirmDialog } from "@/components/primitives";
import { apiReason, fetchJSON } from "@/lib/api";
import {
  OCI_DEVCONTAINER_ACCEPT_PATH,
  OCI_DEVCONTAINER_PATH,
  OCI_DEVCONTAINER_REVOKE_PATH,
  OCI_FORGET_ENGINE_PATH,
  OCI_IMAGE_PRUNE_PATH,
  OCI_IMAGE_PULL_PATH,
  postSandboxTwin,
  type DevcontainerView,
  type OciLinesReply,
  type OciPullState,
} from "@/lib/cliTwinsSandbox";

function Lines({ lines }: { lines: string[] | null | undefined }) {
  if (!lines || lines.length === 0) return null;
  return <pre className="max-h-48 overflow-auto whitespace-pre-wrap rounded-2 bg-bg-2 p-2 font-mono text-[11px] text-fg-2">{lines.join("\n")}</pre>;
}

export function SandboxOCITools() {
  const [pull, setPull] = useState<OciPullState | null>(null);
  const [prune, setPrune] = useState<OciLinesReply | null>(null);
  const [socket, setSocket] = useState("");
  const [repo, setRepo] = useState("");
  const [dc, setDc] = useState<DevcontainerView | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const timer = useRef<number | undefined>(undefined);

  // A pull started earlier (or in another tab) shows its lines.
  useEffect(() => {
    let live = true;
    const poll = async () => {
      try {
        const st = await fetchJSON<OciPullState>(OCI_IMAGE_PULL_PATH);
        if (!live) return;
        setPull(st);
        if (st.state === "running") timer.current = window.setTimeout(() => void poll(), 1500);
      } catch {
        // Not served (the driver is not in this build): the button reports it.
      }
    };
    void poll();
    return () => {
      live = false;
      window.clearTimeout(timer.current);
    };
  }, [busy]);

  async function run(key: string, f: () => Promise<void>) {
    setBusy(key);
    setErr("");
    setNote("");
    try {
      await f();
    } catch (e) {
      setErr(apiReason(e));
    } finally {
      setBusy("");
    }
  }

  const startPull = () => run("pull", async () => setPull(await postSandboxTwin<OciPullState>(OCI_IMAGE_PULL_PATH, {})));
  const doPrune = () => run("prune", async () => setPrune(await postSandboxTwin<OciLinesReply>(OCI_IMAGE_PRUNE_PATH, {})));
  const forget = () =>
    run("forget", async () => {
      const out = await postSandboxTwin<{ socket: string }>(OCI_FORGET_ENGINE_PATH, { socket: socket.trim() });
      setNote(`Forgot the engine recorded for ${out.socket}; the next probe records the daemon it finds there.`);
    });
  const preview = () =>
    run("preview", async () => {
      setDc(null);
      setDc(await fetchJSON<DevcontainerView>(OCI_DEVCONTAINER_PATH, { repo: repo.trim() }));
    });
  const accept = (v: DevcontainerView) =>
    run("accept", async () => {
      const ok = await confirmDialog({
        title: "Use this repository's .devcontainer image?",
        body: `Container sandboxes of ${v.repo} then start from ${v.image}, with your tool's own settings and sign-in bound into it. A changed image asks again.`,
        confirmLabel: "Accept",
      });
      if (!ok) return;
      await postSandboxTwin(OCI_DEVCONTAINER_ACCEPT_PATH, { repo: v.repo, image: v.image });
      setNote("Accepted for this repository and this digest only.");
      setDc({ ...v, accepted: true, accepted_image: v.image });
    });
  const revoke = () =>
    run("revoke", async () => {
      const out = await postSandboxTwin<{ repo: string }>(OCI_DEVCONTAINER_REVOKE_PATH, { repo: repo.trim() });
      setNote(`Revoked for ${out.repo}.`);
      if (dc) setDc({ ...dc, accepted: false, accepted_image: "" });
    });

  return (
    <div className="space-y-3 rounded-2 border border-line-1 p-3 text-[12px]" data-testid="sandbox-oci-tools">
      <p className="font-medium text-fg-1">Container engine actions</p>
      {err && (
        <p className="text-danger" role="alert">
          {err}
        </p>
      )}
      {note && <p className="text-fg-2">{note}</p>}

      <div className="space-y-1">
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" iconLeft={Download} loading={busy === "pull" || pull?.state === "running"} onClick={() => void startPull()}>
            Pull Observer&apos;s default image
          </Button>
          <ConfirmButton
            size="sm"
            variant="secondary"
            iconLeft={Trash2}
            loading={busy === "prune"}
            confirmLabel="Remove?"
            armedNote="Removes the images Observer pulled that the signed manifest revokes, and their tool caches."
            onConfirm={() => void doPrune()}
          >
            Remove revoked images
          </ConfirmButton>
        </div>
        <p className="text-[11px] text-fg-3">The engine fetches the image by its signed digest; Observer reads it back and records it.</p>
        {pull && pull.state !== "" && (
          <div className="space-y-1">
            <p className={pull.state === "failed" ? "text-danger" : "text-fg-2"}>
              {pull.state === "running" ? "Pulling..." : pull.state === "done" ? "Pulled." : `Pull failed: ${pull.error ?? ""}`}
            </p>
            <Lines lines={pull.lines} />
          </div>
        )}
        {prune && (
          <div className="space-y-1">
            {prune.error && <p className="text-danger">{prune.error}</p>}
            <Lines lines={prune.lines} />
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-end gap-2">
        <Input label="Engine socket (blank: the one the driver uses)" value={socket} mono onChange={(e) => setSocket(e.target.value)} className="w-80" />
        <ConfirmButton
          size="sm"
          variant="secondary"
          iconLeft={Eraser}
          loading={busy === "forget"}
          confirmLabel="Forget?"
          armedNote="Do this only after you checked the engine that changed. The next probe trusts what it finds."
          onConfirm={() => void forget()}
        >
          Forget recorded engine
        </ConfirmButton>
      </div>

      <div className="space-y-2">
        <p className="font-medium text-fg-1">A repository&apos;s .devcontainer image</p>
        <div className="flex flex-wrap items-end gap-2">
          <Input label="Repository (absolute path)" value={repo} mono placeholder="/home/me/project" onChange={(e) => setRepo(e.target.value)} className="w-80" />
          <Button size="sm" variant="secondary" iconLeft={Eye} loading={busy === "preview"} disabled={!repo.trim()} onClick={() => void preview()}>
            Review
          </Button>
          <Button size="sm" variant="secondary" iconLeft={ShieldOff} loading={busy === "revoke"} disabled={!repo.trim()} onClick={() => void revoke()}>
            Revoke
          </Button>
        </div>
        {dc && (
          <div className="space-y-1 rounded-2 border border-warn/30 bg-warn/5 p-2 text-[11px] text-fg-2" data-testid="sandbox-oci-devcontainer">
            <p>
              Repository: <span className="font-mono">{dc.repo}</span>
            </p>
            <p className="break-all">
              Image: <span className="font-mono">{dc.image}</span>
            </p>
            {dc.env.length > 0 && <p>Environment it sets: {dc.env.join(" ")}</p>}
            {dc.dropped_env.length > 0 && <p>Environment refused (Observer-owned or unsafe names): {dc.dropped_env.join(", ")}</p>}
            {dc.ignored.length > 0 && <p>Ignored (never run, never honoured): {dc.ignored.join(", ")}</p>}
            {dc.accepted ? (
              <p className="text-ok">Accepted for this digest.</p>
            ) : (
              <>
                {dc.accepted_image && <p className="text-warn">A different digest was accepted before: {dc.accepted_image}</p>}
                <Button size="sm" variant="primary" iconLeft={ShieldCheck} loading={busy === "accept"} onClick={() => void accept(dc)}>
                  Accept this image
                </Button>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
