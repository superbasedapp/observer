// Package sut samples the system under test's own resource use from its
// container cgroup: CPU seconds (for CPU-seconds per 1k requests, the
// goodput-per-core input) and resident memory (idle, peak). It reads cgroup
// files only; the caller resolves a container name to its id.
package sut
