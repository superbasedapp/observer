// SandholdCardConsent.tsx is the SandHold node card's Agree (W4b,
// 2026-12-02): a launch on SandHold uploads the project folder, and the
// agreement to that is recorded per project. The card lets a person pick a
// project and agree here, the same consent screen and route the New Terminal
// dialog and Settings > Sandbox > Hosted use (HostedUploadConsent). Guard rule
// R-165 refuses an agent's agree; the daemon sees the agreement at once.
import { useState } from "react";
import { ComboChip } from "@/components/primitives";
import { HostedUploadConsent } from "@/components/sandboxHosted/HostedUploadConsent";
import { useProjectRootOptions } from "@/lib/usePickerSources";
import type { SandboxBackendAvail } from "@/lib/types";

const SANDHOLD_ROW = { id: "sandhold", label: "SandHold" } as SandboxBackendAvail;

export function SandholdCardConsent({ onAgreed }: { onAgreed?: () => void }) {
  const [folder, setFolder] = useState("");
  const [nonce, setNonce] = useState(0);
  const roots = useProjectRootOptions(true);
  return (
    <div className="space-y-1" data-testid="sandhold-card-consent">
      <span id="sandhold-card-consent-project" className="block font-medium text-fg-1">Agree for a project</span>
      <ComboChip
        label="Agree for a project"
        labelledBy="sandhold-card-consent-project"
        hideTriggerLabel
        fullWidth
        value={folder}
        onChange={(v) => setFolder(v)}
        options={[{ value: "", label: <span>Pick a project</span>, searchable: "" }, ...roots.options.map((o) => ({ value: o.id, label: <span className="font-mono">{o.label}</span>, searchable: o.label }))]}
        buttonValueRender={() => <span className="font-mono">{folder || "Pick a project"}</span>}
      />
      <span className="block text-[11px] text-fg-3">
        A run on SandHold sends the project folder to the node. Pick a project to see exactly what it sends and agree to it. Nothing is sent until a launch.
      </span>
      {folder && (
        <HostedUploadConsent
          row={SANDHOLD_ROW}
          folder={folder}
          refreshKey={nonce}
          agreedText="Agreed for this project. Runs on SandHold from it can start."
          onAgreed={() => {
            setNonce((n) => n + 1);
            onAgreed?.();
          }}
        />
      )}
    </div>
  );
}
