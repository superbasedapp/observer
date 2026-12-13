// Package tunnelpipe copies bytes both ways between two connections for the
// node's opaque tunnels: the proxy's OpenCode Zen pass-through
// (internal/proxy/passthrough.go) and the hosted box relay in front of it
// (cmd/observer/terminal_sandbox_hosted_proxystamp.go).
//
// A tunnel is opaque (TLS end to end), so the pipe cannot see request
// boundaries. It sees only when bytes last moved and in which direction, and
// every rule here is written against those two facts:
//
//   - Idle: no byte either way for Limits.Idle closes the tunnel (fork review
//     ZEN-2: an idle tunnel held a slot of the proxy's tunnel cap until the
//     daemon restarted).
//   - Lifetime: past Limits.MaxLife the tunnel winds down (below), and it is
//     closed outright at MaxLife+Idle.
//   - Wind-down: while Limits.Stop reports true (the proxy is draining for an
//     update or stopping) a tunnel closes once no byte has crossed either
//     way for Limits.Quiet (30 s), and past MaxLife once none has for
//     Limits.LifeQuiet (2 min). The pause is the same in both directions:
//     the pipe cannot tell a response that ended from one that is pausing (a
//     reasoning model thinking), so a short pause never closes a tunnel
//     (v1.49.2 FORKFIX review S1). A write still in progress (a slow reader)
//     is never quiet. A stream that never pauses that long is left to the
//     drain's own deadline and the stopping proxy's grace.
//   - Refusal: while Limits.Refuse reports true (the owner's policy no
//     longer allows the tunnel, v1.49.2 review R2-S4) the tunnel closes at
//     its next pause of Limits.Quiet, and outright once Refuse has answered
//     true without a break for Limits.Quiet, so a busy keep-alive tunnel
//     does not outlive a policy change by more than that.
//
// The package has no HTTP, file system, process or database access, and no
// other internal package (imports_test.go).
package tunnelpipe
