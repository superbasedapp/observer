// Package forkmigrations embeds the hosted cloud service store's fork-owned
// migration track (internal/migplan/forktrack): the private fork's own
// schema steps, kept out of upstream's numbered lineage in
// internal/cloudserver/db/migrations. The cloud runner (internal/cloudserver/db)
// applies them after upstream's steps and records them in a ledger table of
// its own, sbci_fork_migrations, because the cloud store's upstream ledger
// (sbci_migrations) is one row per upstream step with no key/value store.
//
// F001 is the anonymous telemetry lane (pre-track numbers 0045, 0155, 0160,
// none deployed). F002 is the sign-up acceptance record and the sign-up
// record queued for central billing (2026-12-06). F003 is the staff device
// login (staff_device_grants, staff_sessions.method; L3, 2026-12-06). F004
// is the staff console's deletion dry run and resume definers (T18.3b,
// 2026-12-07). F005 gives F001's telemetry tables row-level security under a
// signed install context and least-privilege grants (v1.49.1 merge, lead
// ruling B7, 2026-12-10).
//
// A step here is never edited once a store ran it, and every step must be
// idempotent against any upstream head.
package forkmigrations

import "embed"

// Files holds the fork track's F<NNN>_<name>.sql files.
//
//go:embed *.sql
var Files embed.FS
