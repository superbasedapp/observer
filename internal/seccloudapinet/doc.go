// Package seccloudapinet is the one network seam of Observer's own cloud
// checks (internal/seccloudapi): GET only, to an exact list of provider API
// hosts over HTTPS on port 443, with no redirect followed, no cookie kept
// and a cap on every answer. The only other address it reaches is the one
// local stand-in a registered account names (a loopback http(s) address,
// for a test without a real account).
//
// It is egress lane security.cloud.api (tests/invariant/egress_lanes_test.go,
// ledger rows SHR-3 and SECCLOUD-2 in docs/security.md). It runs only from
// `observer security cloud scan` or the Cloud card's Scan, which a person
// starts for an account they registered with an accept that names it; only
// cmd/observer imports it. The sign-in headers it sends are never logged,
// printed or returned; an error names the host, never a header or a body.
package seccloudapinet
