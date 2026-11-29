// Package budget is gwbench's overshoot calculator (benchmark plan test F1,
// target T9): N concurrent calls fired at once against a cap already filled
// to X%, with the mock upstream returning exact, known usage.
//
// The truth is the UPSTREAM's log, not the client's view: what a provider
// would bill is every call that reached it (a gateway retry is two calls).
// Overshoot is the spend that landed above the cap; the reconcile error
// compares the gateway's own ledger (read through its admin API by a stack
// script) with that truth.
package budget
