// Package pastore is the SQL seam of the platform setup assistant's meter
// (wave 4 lane W4-ASSIST-B): the one writer of platform_assistant_spend and
// platform_assistant_holds (org PostgreSQL 0648), on the HOST login.
//
// Ledger implements platformassistant.Ledger. Reserve locks today's window
// row (every reservation takes it first, so the platform's daily cap and
// each org's caps are decided serially across every org and replica), reads
// the platform's and the org's committed spend, the org's questions this
// month and its turns in flight from the holds, decides through
// platformassistant.Request and internal/reserve, and writes the hold and the
// new day total in the same transaction. Close settles, releases or
// reconciles a hold by internal/reserve's settle table, idempotently by hold
// id, and records the turn's reported token counts. ReconcileStale books the
// estimate of a hold whose turn died without settling, never under-counting.
//
// PostgreSQL only (D-24): the org SQLite lineage is frozen and has none of
// these tables.
package pastore
