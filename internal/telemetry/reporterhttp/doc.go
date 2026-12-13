// Package reporterhttp is the telemetry rail's HTTP transport to a self-hosted
// observer_reporter (the node holds a reporter install token after `observer
// telemetry register`). It posts one encoded envelope to POST /v1/ingest and
// maps the answer onto the contract's closed error vocabulary.
//
// It is the declared egress lane telemetry.rail
// (tests/invariant/egress_lanes_test.go). The collector, internal/telemetry,
// holds no HTTP client and no SQL (TEL-S9): it builds the envelope, this
// package carries it, and the cloud lane carries the same bytes through
// internal/cloudgateway instead.
package reporterhttp
