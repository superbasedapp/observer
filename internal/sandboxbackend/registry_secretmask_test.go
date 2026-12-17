package sandboxbackend

import "testing"

// TestOnlyBwrapMasksWorkspaceSecrets pins the capability the security
// assessments module checks before it asks a launch to hide workspace secret
// files (internal/sandbox secretmask.go): bubblewrap has the planner, no other
// row does. A row gains it by growing a planner and a row here, not by a
// default.
func TestOnlyBwrapMasksWorkspaceSecrets(t *testing.T) {
	t.Parallel()
	for _, id := range IDs() {
		c, ok := Get(id)
		if !ok {
			t.Fatalf("IDs() names %q but Get does not find it", id)
		}
		want := id == BackendBwrap
		if got := c.CanMaskWorkspaceSecrets(); got != want {
			t.Errorf("%s: CanMaskWorkspaceSecrets() = %v, want %v", id, got, want)
		}
	}
}

// TestZeroCapabilityCannotMaskWorkspaceSecrets: the zero value means not
// grounded, never "can".
func TestZeroCapabilityCannotMaskWorkspaceSecrets(t *testing.T) {
	t.Parallel()
	var c Capability
	if c.CanMaskWorkspaceSecrets() {
		t.Fatal("a zero Capability must not claim it can mask workspace secrets")
	}
}

// TestOnlyBwrapRecordsLoopback pins the capability the security assessments
// module checks before it asks a launch to record the box's loopback traffic:
// bubblewrap has the holder, no other row does.
func TestOnlyBwrapRecordsLoopback(t *testing.T) {
	t.Parallel()
	for _, id := range IDs() {
		c, ok := Get(id)
		if !ok {
			t.Fatalf("IDs() names %q but Get does not find it", id)
		}
		want := id == BackendBwrap
		if got := c.CanRecordLoopback(); got != want {
			t.Errorf("%s: CanRecordLoopback() = %v, want %v", id, got, want)
		}
	}
	var zero Capability
	if zero.CanRecordLoopback() {
		t.Fatal("a zero Capability must not claim it can record")
	}
}

// TestOnlyBwrapNarrowsTierPerRun pins the capability the security assessments
// module checks before it asks a launch for a tighter network tier than the
// machine's setting: bubblewrap builds the box's network from a tier row of the
// launch's own, no other row does.
func TestOnlyBwrapNarrowsTierPerRun(t *testing.T) {
	t.Parallel()
	for _, id := range IDs() {
		c, ok := Get(id)
		if !ok {
			t.Fatalf("IDs() names %q but Get does not find it", id)
		}
		want := id == BackendBwrap
		if got := c.CanNarrowTierPerRun(); got != want {
			t.Errorf("%s: CanNarrowTierPerRun() = %v, want %v", id, got, want)
		}
	}
	var zero Capability
	if zero.CanNarrowTierPerRun() {
		t.Fatal("a zero Capability must not claim it can narrow the tier")
	}
}
