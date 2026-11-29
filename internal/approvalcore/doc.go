// Package approvalcore is the pure core of app approvals (AI gateway
// competitive build-out, wave 3, lane W3-APPROVALS; gap row C3): the decision
// binding, the status vocabulary, the settings rules and the redemption
// table an app's parked tool call is redeemed through.
//
// # The binding (contract C3-9)
//
// Digest is the hex SHA-256 over the RFC 8785 canonical JSON of
// {tool, args, service, run_id, policy_hash}; a duplicate JSON member
// anywhere refuses, as internal/mcpgw/pdp's RequestDigest does. A
// message-only admit (no tool) binds tool "" and args
// {"message_sha256": <hex>} (MessageArgs), the same hash appadmit and the node
// record, so a decision covers exactly that message and no text is stored.
//
// # The redemption table
//
// Resolve walks one ordered rule table (row status, expiry, how the presented
// call matches the row's digest) to an Action; AnswerFor maps the action to
// the HTTP answer. A row is consumed at most once (the store's consume_fence
// CAS); a lost CAS re-reads the row and walks the table again.
//
// # Imports
//
// Pure (CLAUDE.md module rule 1): no database/sql, net/http or fsnotify, and
// no internal/mcpgw package (pdp belongs to the org.agentaccess component; the
// rules are ported, not imported). Pinned by imports_test.go.
package approvalcore
