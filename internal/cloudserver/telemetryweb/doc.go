// Package telemetryweb holds the browser pages of the hosted cloud's
// pseudonymous telemetry lane, ported from observer_reporter (ea14d1a,
// 2026-12-09) for the cloud telemetry parity work (2026-12-11):
//
//   - me/: "My telemetry" at /me/telemetry/, a person's own usage telemetry
//     read with a view token their own install minted (the page calls
//     /v1/me/telemetry/*), and its step-by-step guide at
//     /me/telemetry/guide/ (pictures taken on test data). The page sees
//     only the token it is signed in with; the machine that made it lists
//     and revokes the others;
//   - machines/: "Linked machines" at /machines/, a link group's
//     per-machine usage summaries (platform, client version, first and last
//     seen, and 30-day counts; no prompts, paths or command lines) for
//     whoever holds its current link code (the page calls POST
//     /v1/link/view).
//
// The pages are static shells: they show nothing until the visitor gives a
// token or code, and every number comes from an API call that needs one.
// They run under a strict same-origin Content-Security-Policy with no
// inline script or style. The token never travels in a URL: the page takes
// it from a paste or from the #token= fragment (which no browser sends to a
// server), keeps it in the tab's sessionStorage and strips the fragment.
//
// The package is pure static serving (no database, no auth); the routes and
// their credentials are internal/cloudserver/api's (telemetry_view.go,
// telemetry_link.go). The pages mount only while the lane is on
// (SBCI_TELEMETRY_LANE).
package telemetryweb
