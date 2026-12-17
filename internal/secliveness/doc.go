// Package secliveness decides whether a leaked secret still works (security
// gap closure plan, lane S9; component security.secret-check). It is pure:
// no network, file, database or process import (imports_test.go). It holds
//
//   - the issuer table (issuer.go): one row per issuer (GitHub, AWS, Slack,
//     Stripe) naming how its key is recognized, the one fixed host and
//     request that checks it, which answers mean what, and the issuer's own
//     page for revoking a key;
//   - the AWS request signer (sigv4.go), so the secret access key never
//     leaves the machine: only the key id and a signature are sent;
//   - Find (find.go), which finds the value of a stored secret finding in a
//     file's text again by recomputing the finding's value-free key, and
//     pairs an AWS key id with its secret from the same file;
//   - Judge, which turns an issuer's answer into one of three verdicts:
//     still works, refused, or could not tell.
//
// The value is held only in memory for one check: the store keeps the
// verdict and its time, never the value, and nothing here formats a value
// into a string a caller could log (Request.String and GoString leave the
// headers out). internal/seclivenessnet is the only package that sends the
// request, to the row's host and nowhere else.
package secliveness
