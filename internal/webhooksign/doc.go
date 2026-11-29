// Package webhooksign signs and verifies the org server's outbound webhook
// bodies (AI gateway competitive build-out, wave 2, lane W2-BUDSCOPE, gap
// row A16): an HMAC-SHA256 over "<unix timestamp>.<body>" under a per-URL
// secret, carried in one header,
//
//	X-SBO-Signature: t=<unix seconds>,v1=<lower-case hex HMAC>
//
// A receiver recomputes the HMAC over the timestamp it was sent and the raw
// body bytes, compares in constant time, and refuses a timestamp outside its
// tolerance window (DefaultTolerance), which bounds a replay. During a secret
// rotation a sender may carry several v1 values; Verify accepts the header
// when any one of them matches.
//
// The package is pure: no database/sql, net/http or fsnotify
// (imports_test.go). The secret is a value the caller holds (sealed at rest
// by its owner, internal/orgserver/budget); nothing here stores or logs it,
// and no error carries it, the body or a computed MAC.
package webhooksign
