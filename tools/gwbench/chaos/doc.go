// Package chaos is gwbench's failure-mode kit (benchmark plan tests F3/F4):
// a small TCP fault proxy to put in front of a gateway's database or cache
// (latency, blackhole partition, reset, down), standing in for toxiproxy,
// whose image this harness does not depend on; and the classifier that turns
// a load run's per-request records and the fault window into fail-open vs
// fail-closed counts, the refusal latency, and the recovery time.
package chaos
