// Package secassessclose is the small seam between a penetration test's
// finding and its row in findings (security gap closure plan, lane A6).
//
// A finding of a run reaches findings through the import: the pen test's
// result is derived into SARIF (secassess.DeriveSARIF), imported with the tool
// "other" and recorded under a local key the import computes
// (secscan.Adapt over secfinding.LocalKey). Closing a finding after a replay
// has to find that same row, so this package computes the key from the same
// inputs and the same identity rule the import uses (secscan's
// PartialFingerprintIdentity, the one owner), never from a copy of them. It
// sits beside secassess, not in it: the pure assessment core may not import the
// findings packages.
package secassessclose
