// AppearanceCard - Settings -> Appearance on the node dashboard (L-266 item
// 7): the two per-browser display choices in one place. Theme (light, dark
// or system) also stays in the top bar, where it is a real three-way choice;
// Compact moved here from the bar, where it was a two-segment control that
// read as two buttons. Both are kept in this browser only (localStorage),
// never in config.toml, so they are not governed config and need no save.
//
// It renders in the General section; `?section=appearance` opens it there
// (Settings.tsx SECTION_ALIASES).

import { useEffect, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import { Palette } from "lucide-react";
import { Card } from "@/components/primitives";
import { useTheme } from "@/lib/theme";
import { ThemeToggle } from "@shared/primitives/ThemeToggle";
import { DensityToggle } from "@shared/primitives/DensityToggle";
import { SettingRow } from "@shared/primitives/SettingRow";
import { DENSITY_STORAGE_KEY } from "@shared/lib/density";
import { useDensity } from "@shared/lib/useDensity";

export function AppearanceCard() {
  const { mode, setMode, modes } = useTheme();
  const [density, setDensity] = useDensity(DENSITY_STORAGE_KEY.web);
  // Opened as Settings -> Appearance, the card scrolls into view.
  const asked = useSearchParams()[0].get("section") === "appearance";
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (asked) ref.current?.scrollIntoView?.({ block: "nearest" });
  }, [asked]);
  return (
    <div id="appearance" ref={ref} data-testid="settings-appearance">
      <Card title="Appearance" icon={Palette}>
        <div className="space-y-4">
          <SettingRow
            layout="split"
            control="compact"
            label="Theme"
            description="Light, dark, or follow this computer's setting. Also in the top bar."
          >
            <ThemeToggle value={mode} onChange={setMode} modes={modes} />
          </SettingRow>
          <DensityToggle value={density} onChange={setDensity} />
        </div>
      </Card>
    </div>
  );
}
