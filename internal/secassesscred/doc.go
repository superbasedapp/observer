// Package secassesscred keeps the credential a developer saves for an LLM red
// team target (a bearer token, a key in a header, or a user name and password)
// in the OS keychain, through internal/keystore.
//
// It is the one place the credential is written and read. The pure rules (the
// kinds, what a value must meet, the slot a credential is bound to, the masking)
// are internal/secassess; the sender (internal/secassessnet) is handed a lookup
// function and holds the value for one request; the dashboard route that saves
// and clears it is in internal/intelligence/dashboard. This package opens the
// keychain lazily, on the first read or write, so a node that never saves a
// credential never touches the keychain.
//
// A record is JSON under the name "target.<slot>" of the keychain service
// KeystoreService. It carries the origin (scheme://host:port) the credential was
// saved for, so a record can never be read back for another address. Nothing
// here prints, logs or returns a value other than to the caller that asked for
// that slot, and the Kind lookup the plan reads returns the kind word only.
package secassesscred
