// Package idjag verifies an Identity Assertion JWT Authorization Grant (an
// "ID-JAG", the IETF OAuth working group draft
// draft-ietf-oauth-identity-assertion-authz-grant, revision -06 of 31
// October 2026, sections 3.1 and 4.4.1): a short-lived JWT an
// enterprise identity provider issues to a client, through token exchange,
// for one resource authorization server, which the client then redeems there
// with the RFC 7523 jwt-bearer grant (lane W3-HTTPRELAY's stretch item, gap
// row C14).
//
// This is a verifier only, built and tested against MOCK identity provider
// keys: plan decision D-33 (an IdP tenant for ID-JAG tests) is not taken, so
// nothing here has met a real identity provider, and nothing dials one. It
// is wired to nothing: no relay target takes auth_mode id_jag in this lane
// (the design note
// docs/plans/ai-gateway-competitive/designs/W3-HTTPRELAY-idjag.md says how
// one later would, and which agent_trust_issuer columns an ID-JAG issuer
// needs; Agent Access owns that table and this lane does not alter it).
//
// Verify walks one ordered table of checks (one test per row): the size and
// structure, the header typ (oauth-id-jag+jwt), the algorithm allowlist
// (RS256, ES256 and EdDSA by default; alg none never passes),
// the strict claim decoding (duplicate members refused), the issuer against
// the trust policy, the key by kid within that issuer's keys, the
// signature, the audience (it must contain this resource authorization
// server's issuer identifier), the
// client_id (the client authenticated at it), the subject, the time claims
// with a bounded skew and a bounded lifetime, and, last, the jti once only
// through an injected seen func (the draft makes single use a "can"; this
// verifier requires it). What it returns is the grant's subject, client,
// resource and scope.
//
// The package is pure: no net/http, no database/sql, no file watching
// (imports_test.go). Keys arrive as JWKs (the internal/dpop/jose types
// internal/agentid uses); the jti record arrives as a func.
package idjag
