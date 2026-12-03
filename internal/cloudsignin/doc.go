// Package cloudsignin is the pure core of this machine's superbased cloud
// sign-in state (docs/cloud-intelligence.md "Sign-in kinds and renewal";
// docs/security.md CLOUD-RENEW-1).
//
// A machine signs in one of three ways, and each renews differently:
//
//   - WorkOS (`observer cloud login`): the persisted WorkOS refresh material
//     re-exchanges an expired API token (WorkOS is the refresh authority).
//   - Browser-connected (`observer connect`, or "Connect this machine" in the
//     dashboard): the hosted service delivers an API token at approval and
//     stores no WorkOS material on the machine. An expired token is renewed
//     through POST /v1/auth/renew, proven by the device key, until the
//     machine is disconnected in the portal or sits unused past the idle
//     limit.
//   - --dev-token (local testing): nothing renews it.
//
// The API token itself is opaque (it carries no expiry), so the network
// client records a small, non-secret Record beside it at every sign-in and
// renewal: the kind, the token's expiry, whether the cloud offers renewal,
// and, once a renewal was definitively refused, why the sign-in ended. Derive
// turns that record and the credential presence into the one View that
// `observer cloud status`, the dashboard's Settings > Account card and the
// relay's pull gate all read, so the three never disagree.
//
// The package is pure: stdlib only, no I/O (imports_test.go pins it). The
// record is stored by internal/cloudcred and written by internal/cloudclient.
package cloudsignin
