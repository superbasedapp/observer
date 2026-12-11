import { useState } from "react";
import { Card, Input } from "@/components/primitives";
import type { SecurityScanners } from "@/components/security/ScannersCard";
import { SecurityJobButton } from "@/components/security/SecurityJobButton";
import { SCAN_DB_IMPORT_PATH, SCAN_DB_REFRESH_PATH, TRIVY_DB_REFRESH_PATH, isAbsPath } from "@/lib/securityTwins";

// DatabaseToolsCard - the Scanners tab's database actions, the web twins of
// `observer security scan db refresh`, `scan db import DIR` and `scan
// trivy-db refresh` (T18.3). Each runs the verb's own function as a job and
// shows what it printed. A refresh downloads only after the one-time accept
// above; the import installs a signed set a person copied to this machine
// (guard rule R-165: never an agent's call).
//
// Working surface: calm register, zero delight elements.

export function DatabaseToolsCard({ data, onChanged }: { data: SecurityScanners; onChanged?: () => void }) {
  const [dir, setDir] = useState("");
  const trivy = data.image?.trivy?.selected ?? false;
  return (
    <Card title="Update databases" sub="Refresh the vulnerability databases now, or install a signed set from a folder on this machine">
      <div className="space-y-4 text-[12.5px]" data-testid="database-tools">
        <div className="space-y-1">
          <p className="m-0 text-fg-2">OSV databases (and the exploit data beside them).</p>
          <SecurityJobButton label="Refresh now" path={SCAN_DB_REFRESH_PATH} onDone={() => onChanged?.()} testId="osv-db-refresh" />
        </div>
        {trivy && (
          <div className="space-y-1">
            <p className="m-0 text-fg-2">Trivy's vulnerability database.</p>
            <SecurityJobButton label="Refresh Trivy database" path={TRIVY_DB_REFRESH_PATH} onDone={() => onChanged?.()} testId="trivy-db-refresh" />
          </div>
        )}
        <div className="space-y-2">
          <Input
            label="Import from a folder"
            help="The folder holds the OSV vulnerability export (its manifest and files), plus the KEV and EPSS lists when present."
            mono
            placeholder="/path/to/folder"
            value={dir}
            onChange={(e) => setDir(e.target.value)}
          />
          <SecurityJobButton
            label="Import"
            path={SCAN_DB_IMPORT_PATH}
            body={() => ({ dir: dir.trim() })}
            check={() => (isAbsPath(dir) ? null : "Enter the folder's full path.")}
            onDone={() => onChanged?.()}
            testId="osv-db-import"
          />
        </div>
      </div>
    </Card>
  );
}
