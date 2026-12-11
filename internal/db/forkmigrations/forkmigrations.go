// Package forkmigrations embeds the node store's fork-owned migration track
// (internal/migplan/forktrack): the private fork's own schema steps, kept out
// of upstream's numbered lineage in internal/db/migrations. The node runner
// (internal/db) applies them after upstream's steps and records them as
// schema_meta "fork_migration:<n>".
//
// F001 and F002 are the telemetry rail. Pre-track builds ran them as
// upstream-lineage steps 148/149, 165/166, 212/213, 250/251 and last 262/263;
// internal/db/forklineage.go moves a store's 262/263 records here.
//
// A step here is never edited once a store ran it, and every step must be
// idempotent against any upstream head: it runs after whatever upstream
// steps the store holds.
package forkmigrations

import "embed"

// Files holds the fork track's F<NNN>_<name>.sql files.
//
//go:embed *.sql
var Files embed.FS
