import { VocabDefPill } from "@/components/primitives";
import { ADMISSION_DEGRADED, admissionDegradedLabel } from "@shared/lib/obsVocab";

// DegradedPill: a genuine judge-failure verdict's chip on the node's
// Policies pages (Activity and Test). The shared ADMISSION_DEGRADED labels
// ("not enforced (no judge)") are true only of a call the failure let
// through; a refusal the policy enforced reads "blocked (...)" instead, from
// the same admissionDegradedLabel web2 uses (v1.45.0 e2e, Major 2 follow-up).

/** nodeVerdictBlocked: whether a recorded node verdict refused its call. The
 *  node refuses only under enforce, on a deny or an ask (an ask holds the
 *  call); observe records what it would have done and lets the call go. */
export function nodeVerdictBlocked(mode: string | null | undefined, decision: string | null | undefined): boolean {
  const m = (mode ?? "").trim().toLowerCase();
  const d = (decision ?? "").trim().toLowerCase();
  return m === "enforce" && (d === "deny" || d === "ask");
}

/** AdmissionDegradedPill draws a genuine degraded code with the label that
 *  fits what the verdict did: blocked, or let through. */
export function AdmissionDegradedPill({ code, blocked }: { code: string; blocked: boolean }) {
  return (
    <VocabDefPill of={ADMISSION_DEGRADED} value={code}>
      {admissionDegradedLabel(code, blocked)}
    </VocabDefPill>
  );
}
