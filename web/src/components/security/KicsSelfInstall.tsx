import { Button } from "@/components/primitives";
import { useOptionalLaunchDock } from "@/components/LaunchDock";
import { KICS_ALLOW_COMMAND, KICS_INSTALL_PAGE, KICS_VERSION, kicsBuildCommand } from "@/lib/codeSecurityIac";
import { ScannerOffSwitch } from "@/components/security/ScannerOffSwitch";

// KicsSelfInstall: what a person can do about KICS, which publishes no
// release program Observer could pin and check, so Observer cannot install
// it. Its fix row (lib/codeSecurityFixes engine:no_vendor_release) says so
// and links the vendor's install page; this block adds the way through:
// a terminal with the vendor's source build typed in (never run: the person
// presses Enter), aimed at the folder Observer reads KICS from; the local
// setting without which Observer refuses a program no pinned release vouches
// for; "Check again", which reads the state again; and the switch that turns
// KICS off. With Trivy installed (it checks the same files) KICS is optional.
//
// Working surface: calm register, zero delight elements.

const LINK = "text-accent underline decoration-dotted underline-offset-2 hover:text-fg-1";
const CODE = "block whitespace-pre-wrap break-all rounded bg-bg-2 px-2 py-1 font-mono text-[11px] text-fg-2";

/** KicsSelfInstall is the block under KICS's "cannot be installed" line. */
export function KicsSelfInstall({
  os,
  dir,
  unpinnedAllowed,
  coveredBy,
  onCheckAgain,
  testid = "kics-self-install",
}: {
  /** The daemon's operating system (GOOS). */
  os?: string;
  /** The folder Observer reads KICS from (the build goes there). */
  dir?: string;
  unpinnedAllowed?: boolean;
  /** The installed scanner that checks the same files, if any. */
  coveredBy?: string;
  /** Reads the state again (the person built it, or turned KICS off). */
  onCheckAgain: () => void;
  testid?: string;
}) {
  const dock = useOptionalLaunchDock();
  const build = kicsBuildCommand(os, dir);
  return (
    <div className="space-y-1.5 text-fg-3" data-testid={testid}>
      <p className="m-0">
        {coveredBy
          ? `${coveredBy} is installed and checks the same files, so KICS is optional: it does not count as a scanner that needs setup.`
          : "Until KICS is installed, the files only it checks read not scanned, never clean."}
      </p>
      {build ? (
        <>
          <p className="m-0">
            {`To use KICS anyway, build version ${KICS_VERSION} from its source, as `}
            <a href={KICS_INSTALL_PAGE} target="_blank" rel="noopener noreferrer" className={LINK}>
              its install page
            </a>
            {` describes (this needs Git and Go). This command clones it into a kics-src folder in your home folder and puts the program, with its rules beside it, in the folder Observer reads KICS from: ${dir}.`}
          </p>
          <code className={CODE} data-testid={`${testid}-command`}>
            {build}
          </code>
          {!unpinnedAllowed && (
            <>
              <p className="m-0" data-testid={`${testid}-allow`}>
                A build from source matches no release Observer pins, so Observer refuses to run it until you allow that for KICS on this
                machine with the command below. It then runs only in the no-network sandbox, and its results are labelled unverified.
              </p>
              <code className={CODE}>{KICS_ALLOW_COMMAND}</code>
            </>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {dock && (
              <Button size="sm" variant="secondary" onClick={() => dock.openNewTerminalWithCommand(build)} data-testid={`${testid}-terminal`}>
                Open a terminal with the build command typed in
              </Button>
            )}
            {dock && !unpinnedAllowed && (
              <Button size="sm" variant="secondary" onClick={() => dock.openNewTerminalWithCommand(KICS_ALLOW_COMMAND)} data-testid={`${testid}-allow-terminal`}>
                Open a terminal with the allow setting typed in
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={onCheckAgain} data-testid={`${testid}-check`}>
              Check again
            </Button>
          </div>
        </>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" onClick={onCheckAgain} data-testid={`${testid}-check`}>
            Check again
          </Button>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2" data-testid={`${testid}-switch`}>
        <span>{coveredBy ? "Or turn KICS off here:" : "Or turn KICS off here (it stops counting as needing setup):"}</span>
        <ScannerOffSwitch id="security.scan.kics" name="KICS" onChanged={onCheckAgain} testid={`${testid}-off`} />
      </div>
    </div>
  );
}
