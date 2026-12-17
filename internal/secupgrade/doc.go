// Package secupgrade is the pure core of "Try this upgrade" (security gap
// closure plan, lane S7; docs/code-security.md "Try this upgrade"): for a
// vulnerable direct npm, Go or Python dependency with one known smallest
// fixed version, it says whether the trial is offered, plans the fixed
// command list a sandbox runs (install, build and test; apply the version
// with the project's own package manager; install, build and test again;
// commit) with the registry hosts the run may reach, and reads the steps'
// outcomes into one of five results:
//
//   - "Build and tests gave the same result"
//   - "already failing before"
//   - "broke"
//   - "nothing was proved: no tests"
//   - "could not run"
//
// Never "safe": the same result says only that this project's own build and
// tests did not change.
//
// Each decision is a table walked top-down: the package manager rows
// (managerRows), the offer rules (Offer) and the result rows (Classify).
//
// Pure: no database, network, subprocess or filesystem, and no other
// observer package (imports_test.go). The caller reads the project's files
// and the finding, runs the steps in the sandbox and passes plain values in.
package secupgrade
