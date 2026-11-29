// Package streamguard is the AI gateway's output-side guard behind seam S-2
// (aigateway.ResponseGuardFactory). The guard itself is the pure core in
// internal/streamguard/engine, which the node's /up app lane shares; this
// package adapts it to the gateway's seam types (GuardMode, GuardVerdict,
// ResponseMeta, ResponseGuard) and keeps the gateway-facing API: Config,
// NewFactory, the checker vocabulary (aliases of the engine's), and the per-
// org guard plan source (Plan, PolicySource). See the engine's package doc
// for the hold-back modes, the SGUARD-1 guarantees and the contract clauses.
//
// The node binary must not import this package (it links internal/
// aigateway); it imports the engine.
package streamguard
