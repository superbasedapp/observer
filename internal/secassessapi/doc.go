// Package secassessapi is the pure core of the API access test (lane A5 of the
// security gap closure plan): a person points a test at an OpenAPI 3.0 or 3.1
// file in the project and at a loopback address with a port, gives two test
// accounts and an optional admin account (bearer tokens or API keys, kept in
// the system keychain), and Observer sends the requests itself, with no agent,
// and judges three kinds of access mistake: a call that works with no login
// where the file says one is needed (CWE-306), one account reading another
// account's record (CWE-639), and an ordinary account calling an admin call
// (CWE-862 or CWE-863).
//
// This package reads bytes it is given and decides. It opens no file, makes no
// connection and sees no token: a request names the account it is for ("a",
// "b" or "admin") and the sender, which the cmd layer builds from
// internal/secassessapinet and the keychain store, puts the credential on the
// request and hides it again in what it hands back. Every answer is judged by a
// closed rule table over the recorded answers (rules.go), one row per case, so
// the same recorded answers always give the same verdict.
//
// What it produces is the same shape the agent-run penetration test produces: a
// PentestDoc whose findings carry an attack request and a control request in
// the request log (so the evidence rows of internal/secassess read them the same
// way), plus the log itself and a report. Nothing here says a finding is
// verified or confirmed: a finding says what two recorded answers showed.
package secassessapi
