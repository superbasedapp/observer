// Command affectedfn builds the affected-functions records of the
// security gap closure plan, section 3, S6: for one npm or PyPI advisory,
// the public functions of the package an app calls to reach the flaw, or
// why there is no useful list ("no useful list" with a reason, or "could
// not tell").
//
// The path for one advisory:
//
//  1. prepare: read the advisory (the public OSV export, or a local
//     all.zip), the package's published releases, and the changed code:
//     the linked fix commit (git, as data, a bare partial fetch) or,
//     without one, the last affected and first fixed releases compared.
//     Parse both sides with the in-tree tree-sitter backend, find the
//     functions whose own body changed, locate them in the last affected
//     release, and trace up the name-matched call graph to the public
//     functions (the surface an app imports). Write one review packet per
//     side (a and b).
//  2. review: two independent reviewers each read only their own packet
//     and write a verdict file. Any reviewer writes the same files: a
//     person, a separate agent, or the runner (review), which sends
//     packets to a configured model endpoint and is off until configured.
//  3. decide: combine the verdicts (internal/secaffected.Combine): when a
//     and b agree, the decision stands; when they disagree, decide writes
//     a third packet (c) and a third verdict decides; when no two agree,
//     "could not tell". An agreed list that is too broad for the bar
//     becomes "no useful list" (too_broad).
//  4. feed: gather the records into the feed file; vendorsign affectedfn
//     signs and publishes it as security.affected_functions; check
//     verifies a publish the way a node would.
//
// The queue verbs run the same path over the advisories of a registry's
// most-used packages, stopping and resuming at any point, and report the
// cost per advisory so the full run can be priced first.
//
// Safety: no package code is ever run, installed or imported. Archives are
// read in memory as data (file-count, per-file and total size caps; links
// and special entries skipped; a path that climbs, is absolute or holds a
// backslash or drive letter refuses the archive), and nothing from them is
// written to disk. Each archive's digest is checked against the one the
// registry publishes before it is read. git runs with no hooks, no system
// or user configuration, no credential helper and https only; nothing is
// checked out. The work directory holds packets with code excerpts and is
// never committed.
//
// A record never hides a finding: an app that imports the package and
// calls none of the listed functions is "imported, no call found", never
// "not affected". The data credits the GitHub Advisory Database and the
// PyPI Advisory Database (CC-BY 4.0); see docs/affected-functions.md.
package main
