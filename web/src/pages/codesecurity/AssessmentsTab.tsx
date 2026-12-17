import { useCallback } from "react";
import { useSearchParams } from "react-router-dom";
import { SecAssessCard } from "@/components/secassess/SecAssessCard";
import type { SecurityProject } from "@/lib/codeSecurity";
import { dueParamOf } from "@/lib/secAssessDue";

// AssessmentsTab is the Code security page's Assessments tab (UX audit
// docs/audits/code-security-ux-audit-2026-12-14.md P2-1): the agent-run
// security assessments (threat models, local pen tests in a sandbox,
// read-only cloud posture checks and the rest), which used to sit at the
// bottom of the Overview. The card is the security-assessments module's
// own (components/secassess, an insulated module with its own owner); this
// tab only mounts it, exactly as the Overview did, in the same two-column
// grid its full-width class expects.
//
// The Due reminder's links (lane A8, beta) land here as ?due=<project>: the
// card opens the normal start form on that project's ready plan, and the tab
// takes the parameter off the address so a reload does not open it again.
//
// The tab is a rider of Overview (lib/nodePageTabs.ts RiderTab): the
// assessment routes are governed as code-security/overview, so it is shown
// and hidden with that tab.

/** AssessmentsTab mounts the security assessments card for the projects the
 *  status read lists. */
export function AssessmentsTab({ projects }: { projects: SecurityProject[] }) {
  const [params, setParams] = useSearchParams();
  const due = dueParamOf(params);
  const dueOpened = useCallback(
    () =>
      setParams(
        (p) => {
          const next = new URLSearchParams(p);
          next.delete("due");
          return next;
        },
        { replace: true },
      ),
    [setParams],
  );
  return (
    <div className="grid min-w-0 gap-4 xl:grid-cols-2" data-testid="code-security-assessments">
      <SecAssessCard projects={projects} openDue={due} onDueOpened={dueOpened} />
    </div>
  );
}
