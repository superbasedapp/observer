// AdmissionMarkPill draws a trace's admission decision (FX-C, B-1 / U-20)
// as the ADMISSION_DECISION vocab chip, on the Traces list and in the trace
// inspector. Nothing renders for a trace without verdicts.
//
// The chip's words are the org dashboard's verdict words (web2's
// lib/verdicts VERDICT_DECISION_WORDS: "Blocked", "Would be blocked",
// "Held for review"), so the same verdict reads the same on the machine and
// in the org Explorer (e2e finding n3); the tone stays the vocab's.

import { VocabDefPill } from "@shared/primitives/VocabDefPill";
import { ADMISSION_DECISION } from "@shared/lib/obsVocab";
import { admissionChip, type AdmissionMark } from "@/lib/admissionMark";

/** ADMISSION_CHIP_WORDS: each chip value in the org dashboard's words. A
 *  value not listed keeps the vocab's own label. */
export const ADMISSION_CHIP_WORDS: Readonly<Record<string, string>> = {
  allow: "Allowed",
  flag: "Flagged",
  ask: "Held for review",
  would_block: "Would be blocked",
  deny: "Blocked",
};

export function AdmissionMarkPill({ mark, withCriterion }: { mark?: AdmissionMark | null; withCriterion?: boolean }) {
  const chip = admissionChip(mark);
  if (!chip) return null;
  return (
    <span className="inline-flex items-center gap-1" data-testid="trace-admission">
      <VocabDefPill of={ADMISSION_DECISION} value={chip.value} title={chip.title}>
        {ADMISSION_CHIP_WORDS[chip.value]}
      </VocabDefPill>
      {withCriterion && mark?.criterion_id && <span className="text-[12px] text-fg-3">{mark.criterion_id}</span>}
    </span>
  );
}
