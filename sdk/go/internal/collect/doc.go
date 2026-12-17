// Package collect holds the rules of the SDK's log and runtime-metric
// collectors (contract sdk/contract/collector-cases.json,
// docs/plans/plane-a-sdk-buildout/contracts/collectors.md): the options and
// their resolution, the log modes, the duplicate check and the rate cap, the
// drop summary, the content rules, the stack-trace cap, the export refusals,
// the collectors' states and counters, and the seam the apm add-on registers
// on.
//
// It has no dependency the core SDK does not already have and does no I/O:
// the core (package superbased) resolves the options and decides each
// collector's state; the add-on (module
// github.com/superbasedapp/observer/sdk/go/apm, which may import this
// package because its path is under sdk/go) runs the log handler and the
// exporters and asks an Engine what to send.
//
// The add-on and the core are released together, on one version. Keep the
// two on the same version: this package is their shared seam and is not
// public API.
package collect
