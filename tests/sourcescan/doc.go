// Package sourcescan holds the tests that read the whole source tree: the
// scans that used to live in cmd/observer (the no-bare-usd guard, the tool
// home variable scan, the keychain service scan, the one-devcontainer-reader
// pin) and the sandbox adversarial-case bookkeeping gates.
//
// They live here, not in cmd/observer, because of what a carried gate runs
// (tools/testrunner, "Carried gates"): a package whose test files name the
// module root by path reads every file, so every change selects it. In
// cmd/observer that made the node binary's whole suite (about 196
// unit-minutes on the gate of 5c263ebff9) run for a change it does not
// import. This package is small, so running it for every change is cheap,
// and cmd/observer is selected by its import closure and its own files
// only.
//
// A scan whose result cmd/observer compares with one of its own tables
// (the dollar-site allow-list, the tool home pin table, the keychain
// service list) is split in two:
//
//   - the scan runs here and must equal the committed record under
//     cmd/observer/testdata/sourcescan/ (TestScanRecordsAreCurrent);
//   - cmd/observer's test reads that record, a file of its own package, and
//     compares it with the table.
//
// So a change that adds a dollar site, a home variable or a keychain
// service fails here until the record is regenerated, and the regenerated
// record is a changed file of cmd/observer, which selects cmd/observer's
// comparison. Regenerate with:
//
//	go test ./tests/sourcescan -run TestScanRecordsAreCurrent -update
//
// The records are computed over the private tree; in the public tree
// (scripts/release.sh PRIVATE_ONLY_PATHS) the comparison is skipped and
// cmd/observer's tests read the same committed records.
package sourcescan
