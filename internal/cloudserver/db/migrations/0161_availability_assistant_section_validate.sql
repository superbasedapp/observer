-- 0161_availability_assistant_section_validate.sql - validates the CHECK
-- 0160 added NOT VALID on availability_inputs.section (wave 4 lane
-- W4-ASSIST-B; migcheck's online rule: the validating scan runs under SHARE
-- UPDATE EXCLUSIVE, which lets the staff console's reads and writes go on).
--
-- step: expand
--
-- Every stored row holds one of the three earlier sections, which the wider
-- check accepts.

SET LOCAL lock_timeout = '5s';

ALTER TABLE availability_inputs VALIDATE CONSTRAINT availability_inputs_section_check;
