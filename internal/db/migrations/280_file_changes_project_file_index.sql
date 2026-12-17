-- 280_file_changes_project_file_index.sql - the fix observer's per-file read
-- (lane sec-findings-close, the lead's CPU item of 2026-12-16).
--
-- WHY. internal/store/secfixobs.go::LoadFixEvidence finds the session that
-- last edited one file of a project:
--
--   WHERE project_id = ? AND file_path_hash = ? AND actor = 'ai'
--     AND action_id IS NOT NULL ORDER BY saved_at DESC LIMIT 200
--
-- No index led with (project_id, file_path_hash): the planner used
-- idx_file_changes_project_saved (migration 130) on project_id alone and
-- checked the hash row by row, so each call read every file_changes row of
-- the project. A CPU profile of a 40 GB node put LoadFixEvidence at 12 to 21%
-- of all samples, because the fix observer (cmd/observer/security_fixobs.go)
-- asks it for every finding a rescan cleared.
--
-- This index lets the read seek to the one file and walk its edits newest
-- first. Additive: no table or row changes.
CREATE INDEX IF NOT EXISTS idx_file_changes_project_file_saved
    ON file_changes(project_id, file_path_hash, saved_at);
