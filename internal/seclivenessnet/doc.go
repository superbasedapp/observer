// Package seclivenessnet sends a secret check's one request (security gap
// closure plan, lane S9; component security.secret-check). It is the
// component's only network package (tests/invariant/egress_lanes_test.go,
// lane security.secret-check): HTTPS to the issuer row's own host and no
// other (secliveness.Hosts), no proxy from the environment, no redirect
// followed, no cookie jar, a short timeout, and at most
// secliveness.MaxBody bytes of the answer read to find the issuer's error
// code, then discarded. It returns no error text: a failure is
// Answer.Failed, so no message can carry the request's headers.
package seclivenessnet
