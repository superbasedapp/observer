import { useState } from "react";
import { GuidanceCard } from "@/components/GuidanceCard";
import { GuidanceRescan } from "./ProjectTwinActions";

// GuidanceTab — the existing guidance-file inventory, now one tab among
// several instead of the whole Projects detail view (plan §3.5 GuidanceTab).
export function GuidanceTab({ root }: { root: string }) {
  // A rescan remounts the inventory so it reads the new rows.
  const [scans, setScans] = useState(0);
  return (
    <div className="space-y-2">
      <GuidanceRescan root={root} onDone={() => setScans((n) => n + 1)} />
      <GuidanceCard key={scans} root={root} />
      <p className="text-[10.5px] text-fg-4">
        Version history and per-session availability of skills: see the Skills tab.
      </p>
    </div>
  );
}
