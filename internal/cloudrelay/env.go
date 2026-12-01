package cloudrelay

// The cloud VM's view of the relay. The environment variables the individual
// sets on their Claude Code cloud environment (SBO_CLOUD_SESSION_DESTINATION
// =relay, SBO_CLOUD_SESSION_RELAY_KEY, SBO_CLOUD_SESSION_RELAY_MAC, optional
// SBO_CLOUD_SESSION_RELAY_URL) and the default relay origin have ONE owner,
// internal/cloudsession env.go, which the plugin's flush reads; this package
// keeps only the relay's wire facts.
//
// The put token IS a secret, so it does not belong in an environment
// variable: the owner stores it as a NETWORK SECRET on the relay host
// (Authorization: Bearer sborl_...), which the environment's egress proxy
// injects, so the VM never holds it and the host becomes reachable in the same
// step (cloudsession.EnvRelayToken is the documented, not recommended,
// fallback).

// PutPath is the relay's put route, relative to the relay URL.
const PutPath = "/relay/v1/frames"

// HeaderKeyID carries the frame's key id on a put, so the relay can refuse a
// frame for the wrong key without parsing the body. The body header carries
// it too; the two must agree.
const HeaderKeyID = "X-SBO-Relay-Key"

// CodeRegisteredElsewhere is the relay's 409 code on a pull or ack naming a
// key id that is not the account's active inbox key (lane CCP-INT finding D1:
// two computers on one account; the node stops and says so).
const CodeRegisteredElsewhere = "relay_registered_elsewhere"

// FrameContentType is the put body's media type.
const FrameContentType = "application/vnd.superbased.relay-frame"
