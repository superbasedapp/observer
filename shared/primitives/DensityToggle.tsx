import { SettingRow } from "./SettingRow";
import { Toggle } from "./Toggle";
import { densityRow, type DensityMode } from "../lib/density";

// DensityToggle - the one "Compact" switch (L-266 item 7), the row each
// app's Settings -> Appearance section renders. It replaced the two-segment
// Comfortable / Compact control the three top bars and the phone drawer
// carried: one setting reads as one switch, and a per-browser layout choice
// belongs with the other appearance settings, not in the bar.
//
// Pure: the value comes in, the choice goes out through onChange;
// persistence and the <html> data-density stamp belong to the caller
// (shared/lib/useDensity). The stored values stay "comfortable" and
// "compact" (shared/lib/density.ts), so a choice saved by the old control
// survives.

export function DensityToggle({
  value,
  onChange,
  className,
}: {
  value: DensityMode;
  onChange: (mode: DensityMode) => void;
  className?: string;
}) {
  const compact = value === "compact";
  return (
    <SettingRow
      layout="split"
      control="compact"
      label="Compact"
      subject="Compact"
      description={densityRow("compact").description}
      consequence={compact ? "On. Saved in this browser." : "Off: comfortable spacing, the default."}
      className={className}
    >
      <Toggle
        on={compact}
        onChange={(on) => onChange(on ? "compact" : "comfortable")}
        ariaLabel="Compact"
      />
    </SettingRow>
  );
}
