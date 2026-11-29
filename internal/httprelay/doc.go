// Package httprelay is the pure core of the AI gateway's governed HTTP/API
// relay (lane W3-HTTPRELAY of the AI gateway competitive build-out, gap rows
// C5 and C13).
//
// An org admin defines relay targets: a third-party API at an https base
// URL, the methods and path prefixes a caller may use under it, the request
// headers a caller may send, how the org's stored credential for that
// service is applied, a per-call price and the dial bounds. A call on the
// gateway's relay path (<path_prefix>/_relay/<target_id>/<rest>) is
// authenticated like any gateway call, reserves the target's per-call price
// on the same budget as model calls, gets the target's credential injected
// at send time, is dialled through the public-only dialer (package
// relaynet), settles and writes one metadata-only audit row.
//
// This package holds the decisions only, as tables walked top-down with one
// test per row:
//
//   - Target and ValidateTarget: what a stored target may say (an https base
//     URL with no userinfo, query or fragment, and no non-public IP literal;
//     methods from a closed set; canonical path prefixes; header names that
//     can never be a credential header; an explicit per-call price; bounded
//     timeouts and response size).
//   - ResolvePath: the outbound path for a caller's path under the target,
//     refused outside an allowed prefix or when it is not canonical.
//   - RequestHeaders and ResponseHeaders: the header allow-lists. The
//     caller's gateway key and every client credential header are never
//     forwarded; Set-Cookie never comes back.
//   - BookingFor: what a relay call books, by how it ended (refused before
//     anything was sent books nothing; anything sent books the price).
//   - ThirdPartyNotice: the plain-words text the admin surface shows beside
//     the acknowledgement a target needs before it can be turned on.
//
// It imports no net/http, database/sql or fsnotify (imports_test.go): the
// gateway's relay path (internal/aigateway/gwhttp) and the admin package
// (internal/orgserver/gwrelayadmin) call it with plain values. Request and
// response bodies never reach it.
package httprelay
