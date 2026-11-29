// Package relaynet is the AI gateway HTTP relay's dialer (lane
// W3-HTTPRELAY, Fable finding F-15): the only code that sends a relayed call
// to a customer-supplied target URL.
//
// Every call goes through internal/netguard's guarded client: the resolved
// address is checked at dial time (after DNS, per connection attempt), no
// redirect is followed (a 3xx is refused after the request was sent), the
// connect and the whole call are bounded, and the response body is read
// through a size cap. On a server that serves several organizations
// (Options.Shared, a pooled server) the policy is the zero netguard.Policy:
// public addresses only, with no allowance. A single-organization server uses
// the process default (public addresses plus [outbound].allow_private_cidrs),
// so an operator can relay to a service on their own network.
//
// Do returns how the call ended for the bill (httprelay.Outcome: whether
// anything was sent) and a typed error the gateway's relay path maps to an
// answer by a table: ErrRefused is the dialer refusing the destination (a
// non-public address, a redirect, a non-https URL), ErrResponseTooLarge the
// size cap, ErrTimeout and ErrUnavailable a call that could not complete,
// ErrClientGone a caller that went away. No error carries the request's URL,
// headers or body, so the credential the gateway set never reaches a log.
//
// The package imports no SQL, no store and nothing under internal/orgserver
// (imports_test.go); the composition root injects the Shared flag.
package relaynet
