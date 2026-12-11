// SandholdProfilePicker.tsx is the New Terminal dialog's profile picker for
// a SandHold launch (SandHold decision 2026-12-01). It lists the connected
// node's profiles through the daemon and starts on the configured default
// ([terminal.sandbox.sandhold].template) while the node still has
// it. The choice goes with this launch only, as sandbox_profile; the daemon
// starts the box from it and refuses (and deletes) a box the node says got
// less than the profile asks. Choosing a profile is open to agents; making
// or changing one happens on the SandHold card (Terminals > Settings >
// Sandboxes), in its Profiles section.

import { useEffect, useState } from "react";
import { fetchJSON, localConfirmHeaders } from "@/lib/api";
import { pickerChoice, PROFILES_BASE, refusalOf, setupWords, type ProfilesReply } from "@/lib/sandholdProfiles";

export function SandholdProfilePicker({ value, onChange }: { value: string | null; onChange: (name: string) => void }) {
  const [reply, setReply] = useState<ProfilesReply | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    let live = true;
    void (async () => {
      try {
        const h = await localConfirmHeaders();
        const r = await fetchJSON<ProfilesReply>(PROFILES_BASE, undefined, { headers: { "X-Observer-Confirm": h["X-Observer-Confirm"] ?? "" } });
        if (!live) return;
        setReply(r);
        if (value === null) onChange(pickerChoice(r));
      } catch (e) {
        if (live) setErr(refusalOf(e).error);
      }
    })();
    return () => {
      live = false;
    };
    // The list is read once per dialog; the choice is the caller's.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const chosen = reply?.profiles.find((p) => p.name === value);
  return (
    <div className="mb-3" data-testid="new-terminal-sandhold-profile">
      <label htmlFor="new-terminal-sandhold-profile" className="mb-1 block text-[11px] font-medium text-fg-2">
        SandHold profile
      </label>
      <select
        id="new-terminal-sandhold-profile"
        className="w-full rounded-2 border bg-bg-0 px-2 py-1.5 text-[12px] text-fg-1"
        value={value ?? ""}
        disabled={!reply}
        onChange={(e) => onChange(e.target.value)}
      >
        {/* Nothing sent: the daemon keeps the configured default, so the
            empty choice says so when one is set. */}
        <option value="">{reply?.default ? `This machine's default (${reply.default})` : "No profile: the account's isolation and network"}</option>
        {(reply?.profiles ?? []).map((p) => (
          <option key={p.name} value={p.name}>
            {p.name}
            {p.shared ? " (org)" : ""}
            {reply?.default === p.name ? " (default)" : ""}
          </option>
        ))}
      </select>
      <p className="mt-1 text-[10.5px] leading-relaxed text-fg-3">
        {err
          ? `The profiles could not be read: ${err}`
          : chosen
            ? `${setupWords(chosen.setup)}. The agent and the project folder are this launch's own.`
            : "Make and change profiles on the SandHold card in Terminals > Settings > Sandboxes."}
      </p>
    </div>
  );
}
