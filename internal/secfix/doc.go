// Package secfix is the one table of the Infrastructure security page's
// "not available" reasons (Hosts, Cloud, Domains) and the finding drawer's
// secret check, each with what to do about it (docs/app-design-system.md
// "Every reason links to its fix"; operator rule "no dead ends").
//
// A reason is a closed code. Its row gives the sentence the person reads
// (plain words, no component id, no raw code) and the fix: a switch on the
// card, a link to the organization's own setting with "Ask organization",
// an install button, a terminal with the command typed in, a link to the
// cloud provider's own page, or, when nobody can change it here, a plain
// statement of that. The cards render a row through one web component; a
// reason with no row cannot be shown, and a row with no fix fails
// TestEveryInfraReasonHasAFix (cmd/observer).
//
// Pure: no I/O, no SQL, no HTTP, no process.
package secfix
