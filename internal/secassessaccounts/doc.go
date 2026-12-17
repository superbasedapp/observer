// Package secassessaccounts keeps the test accounts of the API access test (a
// bearer token or an API key the developer pastes) in the OS keychain, through
// internal/keystore.
//
// It is the one place a token is written and read. The pure core
// (internal/secassessapi) names an account slot (a, b or admin) and never holds a
// token; the sender (internal/secassessapinet) is handed a lookup function and
// holds the value for one request; the run record keeps only the account's label
// and where it is kept (HomeKeychain or HomeFile). This package opens the keychain
// lazily, on the first read or write, so a node that never saves an account never
// touches it. Where the machine has no keychain, internal/keystore falls back to
// its owner-only file store, as it does for every other credential.
//
// A record is JSON under the name "acct.<project hash>.<slot>" of the keychain
// service KeystoreService, so two projects never share an account. Nothing here
// prints, logs or returns a token other than to the caller that asked for that
// slot; Describe returns labels, kinds and header names only.
package secassessaccounts
