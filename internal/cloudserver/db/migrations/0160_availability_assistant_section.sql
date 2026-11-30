-- 0160_availability_assistant_section.sql - the availability envelope's
-- assistant section (wave 4 lane W4-ASSIST-B; rulings R-FB-3 to R-FB-5,
-- docs/plans/ai-gateway-competitive/triage-v1.44-feedback-2026-11-27.md
-- section 8).
--
-- step: contract
--
-- availability_inputs.section's CHECK grows 'assistant' (the SQL mirror of
-- staffauth.KnownSections and availcompose.Sections, pinned by
-- TestStaffRoleVocabularyMatchesTheCheck). The one assistant input, key
-- 'platform', holds the free hosted setup assistant's settings staff change
-- in the staff console: the model, the effort, the default agent, the caps
-- (questions per org per month, dollars per org per day, dollars per day
-- across every org, turns in flight per org) and the kill switch (enabled
-- false). The composer signs it into the platform availability envelope as
-- the body's optional assistant row; every pooled host overlays it on its
-- [platform.assistant] config. It carries no credential: the key file is the
-- host's.
--
-- Contract label: a CHECK is dropped and re-added wider. The wider CHECK is
-- added NOT VALID (migcheck's online rule: no validating scan under the
-- ALTER's lock); new and updated rows are checked at once, and 0161
-- validates the stored rows, every one of which holds one of the three
-- earlier sections the new CHECK accepts. No new grant: sbci_staff already
-- writes availability_inputs (0069).

SET LOCAL lock_timeout = '5s';

ALTER TABLE availability_inputs DROP CONSTRAINT IF EXISTS availability_inputs_section_check;
ALTER TABLE availability_inputs ADD CONSTRAINT availability_inputs_section_check
    CHECK (section IN ('components', 'org_controls', 'release_flags', 'assistant')) NOT VALID;
