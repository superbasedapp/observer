// Package seccloudapi is Observer's own read-only cloud posture checker for
// the clouds Prowler does not cover (Hetzner Cloud, Scaleway, OVHcloud):
// component security.cloud, security gap closure plan lane C2.
//
// It is pure. The checks are one table (checks.go), each grounded in the
// provider's public API reference and run only over GET requests. The
// network is injected (a Fetcher; the one implementation is
// internal/seccloudapinet), and so is the clock; the person's own key is
// read by the caller from their own command line config and parsed here
// (credential.go) into a Credential that never prints, marshals or logs its
// values. No SQL, no HTTP client, no exec, no file system (imports_test.go).
//
// Results are the T0 subject-finding contract C2's Prowler results use: a
// check whose every read answered is a part checked in full (Coverage.Scanned
// holds its rule id), so an older finding of that check closes when it is
// not reported again; a check with a read that failed is not checked, never
// clean, and its older findings stay open. Nothing is capped.
package seccloudapi
