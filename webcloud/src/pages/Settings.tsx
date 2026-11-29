// Settings - the portal's per-browser settings (L-266 item 7). Today one
// section, Appearance: the theme and the Compact switch, which left the top
// bar (it was a two-segment control that read as two buttons). Both are
// kept in this browser only (localStorage), never on the account.

import { Card } from "@shared/primitives/Card";
import { PageHeader } from "@shared/primitives/PageHeader";
import { SettingRow } from "@shared/primitives/SettingRow";
import { DensityToggle } from "@shared/primitives/DensityToggle";
import { DENSITY_STORAGE_KEY } from "@shared/lib/density";
import { useDensity } from "@shared/lib/useDensity";
import { ThemeToggle } from "../components/ThemeToggle";
import { routeIcon } from "../lib/nav";

export function Settings() {
  const [density, setDensity] = useDensity(DENSITY_STORAGE_KEY.webcloud);
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title="Settings" icon={routeIcon("/settings")} sub="How this console looks in this browser." />
      <section id="appearance" aria-labelledby="settings-appearance" data-testid="settings-appearance">
        <Card>
          <h2 id="settings-appearance" className="mb-4 text-[13px] font-semibold text-fg-0">
            Appearance
          </h2>
          <div className="space-y-4">
            <SettingRow
              layout="split"
              control="compact"
              label="Theme"
              description="Light, dark, or follow this computer's setting. Also in the top bar."
            >
              <ThemeToggle />
            </SettingRow>
            <DensityToggle value={density} onChange={setDensity} />
          </div>
        </Card>
      </section>
    </div>
  );
}
