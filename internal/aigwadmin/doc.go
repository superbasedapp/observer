// Package aigwadmin is the pure core of `observer aigateway`: setting up the
// organization's AI gateway from this machine, after it is signed in to the
// organization (lane AIGW-D).
//
// It owns, as rule tables walked top-down:
//
//   - the provider preset table (Providers): one row per provider a user
//     names with `setup --provider <id>`, each with its ordered candidate
//     (kind, base URL) pairs; PlanSetup picks the first candidate the
//     organization offers;
//   - the admin credential ladder (ResolveToken): an organization admin API
//     token (sbo-at-...) from stdin, a file, an environment variable or this
//     machine's keychain, in that order, never from the command line;
//   - the provider key ladder (ResolveSecret): stdin, a file, a named
//     environment variable;
//   - the env lines an app needs (EnvLines) from the gateway's address
//     document;
//   - the terminal command an MCP tool hands back instead of taking a key
//     (Command).
//
// Service runs each subcommand against the organization's existing AI
// gateway admin routes (/api/org/ai-gateway/*) through an injected Caller:
// the network call itself lives in internal/orgclient (the org.client egress
// lane), so this package imports no database/sql, net/http or fsnotify
// (pinned by imports_test.go). A Token and a Secret never print: their
// String, GoString and MarshalJSON forms are redacted, and Service never
// copies one into an error or a result.
package aigwadmin
