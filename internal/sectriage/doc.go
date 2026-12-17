// Package sectriage sorts Code security findings with a model (security gap
// closure plan docs/plans/security-gap-closure-plan-2026-12-15.md section 3,
// lane S4; ledger TRIAGE-1).
//
// For each open finding a person chooses to sort, the caller asks the
// configured judge one question: is this finding likely real in this code?
// The prompt carries the rule (its id, message, category and severity), the
// file path and line, and a window of the code around that line (Radius
// lines each side), each line scrubbed with the caller's secret scrubber, a
// line that holds a secret finding withheld, fenced as untrusted text under
// a per-prompt random marker. The answer must be exactly one JSON object
// naming one of three verdicts (likely real, likely false, cannot tell), a
// line inside the window it was shown and a short reason. Anything else (a
// reply that does not parse, an extra field, an unknown verdict, a line
// outside the window) becomes "cannot tell", with the reason why.
//
// The verdict only orders a list: likely real first, then cannot tell, then
// likely false. Nothing here can close, hide or downgrade a finding, and the
// findings that were not sorted are returned beside the sorted ones, each
// with why (a secret finding is never sent; a finding with no file and line,
// or one that is not a code finding, is not sent).
//
// Pure: no SQL, HTTP, file system or process execution (imports_test.go).
// The file read, the judge call and the record are the caller's
// (cmd/observer/security_triage.go). The consent record is the subpackage
// triageconsent.
package sectriage
