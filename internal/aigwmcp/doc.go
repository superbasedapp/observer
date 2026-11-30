// Package aigwmcp is the MCP face of `observer aigateway` (lane AIGW-D):
// tools that mirror the CLI's subcommands so an AI client can read and
// change the organization's AI gateway on the user's behalf.
//
// The rules the tools keep:
//
//   - a raw key is never taken in a tool's arguments: the argument
//     objects are closed (an unknown field is refused) and a value shaped
//     like a key is refused;
//   - no tool changes the organization. A step that needs a provider key,
//     hands back a gateway key or changes the gateway (setup, upstream add,
//     keys mint, upstream disable, policy set) answers with the terminal
//     command the user runs instead (aigwadmin.KeyCommand): a confirm flag
//     an AI client sets is the model's word, not the person's, and the
//     guard's R-165 rows deny those commands to an agent's own shell;
//   - the write tools say WRITE first in their description;
//   - the organization admin API token comes from the host (Deps.Open),
//     which reads it from this machine's keychain only, never from the
//     environment or a tool call.
//
// The package is pure: the network call is the host's (internal/orgclient
// behind aigwadmin.Caller), pinned by imports_test.go.
package aigwmcp
