// LeaveAdmissionWarning is the Leave dialog's AI app policy warning (apps
// seam build contract 2.8, exact text): leaving copies the organization's
// admission.input policy into this machine's local policy without its
// judged rules, and, on a managed machine, the organization is alerted.
// D8: it names the next step (review the local policy) with its link.

import { leaveAdmissionLines, type LeaveAdmission } from "@/lib/appsSeam";
import { guidanceFor } from "@/lib/unavailableGuidance";
import { GuidanceLink } from "@/components/GuidanceNotice";

export function LeaveAdmissionWarning({
  admission,
  orgLabel,
}: {
  admission: LeaveAdmission | null | undefined;
  orgLabel: string;
}) {
  const lines = leaveAdmissionLines(admission, orgLabel);
  if (lines.length === 0) return null;
  const g = guidanceFor("sign_out_judged_removed");
  return (
    <section
      aria-label="AI app policy"
      data-testid="leave-admission"
      className="space-y-1 rounded-2 border border-warn/30 bg-warn-soft px-3 py-2 text-fg-1"
    >
      {lines.map((l) => (
        <p key={l}>{l}</p>
      ))}
      {admission && admission.judged.length > 0 && (
        <p className="text-fg-3">Judged rules removed: {admission.judged.join(", ")}.</p>
      )}
      <p className="text-fg-3">
        {g.next} <GuidanceLink link={g.link} />
      </p>
    </section>
  );
}
