package sandboxbackend

import (
	"reflect"
	"regexp"
	"slices"
	"testing"

	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// TestExecLimitKeysMatchC34 pins the XL-1 key vocabulary to the contract
// C3-4 literals, in order, and checks that Limit and Usage accept exactly
// those keys and reach each key's own cell.
func TestExecLimitKeysMatchC34(t *testing.T) {
	t.Parallel()
	wantLimit := []string{"wall_ms", "cpu_ms", "memory_bytes", "output_bytes", "pids"}
	wantUsage := []string{"wall_ms", "cpu_ms", "memory_peak_bytes", "output_bytes", "egress_bytes", "startup_ms"}
	if got := ExecLimitKeys(); !reflect.DeepEqual(got, wantLimit) {
		t.Fatalf("ExecLimitKeys() = %q, want %q", got, wantLimit)
	}
	if got := ExecUsageKeys(); !reflect.DeepEqual(got, wantUsage) {
		t.Fatalf("ExecUsageKeys() = %q, want %q", got, wantUsage)
	}
	consts := []struct{ got, want string }{
		{ExecLimitWallMS, "wall_ms"},
		{ExecLimitCPUMS, "cpu_ms"},
		{ExecLimitMemoryBytes, "memory_bytes"},
		{ExecLimitOutputBytes, "output_bytes"},
		{ExecLimitPids, "pids"},
		{ExecUsageWallMS, "wall_ms"},
		{ExecUsageCPUMS, "cpu_ms"},
		{ExecUsageMemoryPeakBytes, "memory_peak_bytes"},
		{ExecUsageOutputBytes, "output_bytes"},
		{ExecUsageEgressBytes, "egress_bytes"},
		{ExecUsageStartupMS, "startup_ms"},
	}
	for _, c := range consts {
		if c.got != c.want {
			t.Errorf("constant %q, want the C3-4 literal %q", c.got, c.want)
		}
	}

	// Each cell carries a distinct value, so a key that reached the wrong
	// field would read the wrong one.
	cols := ExecColumns{
		WallMS: ExecLimit{Max: 1}, CPUMS: ExecLimit{Max: 2}, MemoryBytes: ExecLimit{Max: 3},
		OutputBytes: ExecLimit{Max: 4}, Pids: ExecLimit{Max: 5},
		UsedWallMS: ExecUsage{Source: "u1"}, UsedCPUMS: ExecUsage{Source: "u2"}, UsedMemoryPeakBytes: ExecUsage{Source: "u3"},
		UsedOutputBytes: ExecUsage{Source: "u4"}, UsedEgressBytes: ExecUsage{Source: "u5"}, UsedStartupMS: ExecUsage{Source: "u6"},
	}
	for i, k := range wantLimit {
		cell, ok := cols.Limit(k)
		if !ok || cell.Max != int64(i+1) {
			t.Errorf("Limit(%q) = %+v, %v; want the cell with Max %d", k, cell, ok, i+1)
		}
	}
	for i, k := range wantUsage {
		cell, ok := cols.Usage(k)
		if want := "u" + string(rune('1'+i)); !ok || cell.Source != want {
			t.Errorf("Usage(%q) = %+v, %v; want the cell with Source %q", k, cell, ok, want)
		}
	}
	outsideLimit := []string{"", "memory_peak_bytes", "egress_bytes", "startup_ms", "WALL_MS", "wall", "children"}
	for _, k := range outsideLimit {
		if cell, ok := cols.Limit(k); ok || cell != (ExecLimit{}) {
			t.Errorf("Limit(%q) accepted a key outside the limit vocabulary: %+v", k, cell)
		}
	}
	outsideUsage := []string{"", "memory_bytes", "pids", "CPU_MS", "startup", "memory_peak"}
	for _, k := range outsideUsage {
		if cell, ok := cols.Usage(k); ok || cell != (ExecUsage{}) {
			t.Errorf("Usage(%q) accepted a key outside the usage vocabulary: %+v", k, cell)
		}
	}
}

// TestExecColumnsEmpty: the zero value states nothing, and any one cell set
// makes the columns non-empty.
func TestExecColumnsEmpty(t *testing.T) {
	t.Parallel()
	if !(ExecColumns{}).Empty() {
		t.Fatal("the zero ExecColumns is not empty")
	}
	cases := []struct {
		name string
		c    ExecColumns
	}{
		{"wall state", ExecColumns{WallMS: ExecLimit{State: ExecLimitEnforced}}},
		{"cpu source only", ExecColumns{CPUMS: ExecLimit{Source: "x.go: y"}}},
		{"memory max", ExecColumns{MemoryBytes: ExecLimit{Max: 1}}},
		{"output", ExecColumns{OutputBytes: ExecLimit{State: ExecLimitBestEffort}}},
		{"pids", ExecColumns{Pids: ExecLimit{State: ExecLimitEnforced}}},
		{"used wall", ExecColumns{UsedWallMS: ExecUsage{Measured: true}}},
		{"used cpu", ExecColumns{UsedCPUMS: ExecUsage{Source: "x.go: y"}}},
		{"used memory peak", ExecColumns{UsedMemoryPeakBytes: ExecUsage{Measured: true}}},
		{"used output", ExecColumns{UsedOutputBytes: ExecUsage{Measured: true}}},
		{"used egress", ExecColumns{UsedEgressBytes: ExecUsage{Measured: true}}},
		{"used startup", ExecColumns{UsedStartupMS: ExecUsage{Measured: true}}},
	}
	for _, tc := range cases {
		if tc.c.Empty() {
			t.Errorf("%s: columns with a cell set read as empty", tc.name)
		}
	}
}

// vendorHostedRows are the rows whose box runs on a vendor's machines
// (plan decision D-14: they state no exec columns).
var vendorHostedRows = []string{
	BackendE2B, BackendModal, BackendVercelSandbox, BackendDockerSandboxes, BackendInstaBox, BackendDaytona,
}

// selfHosted reports whether a remote row runs on the organization's own
// machines (the org-hosted row discloses org compute), read from the row's
// data, never its id.
func selfHosted(c Capability) bool {
	return slices.Contains(c.Discloses, DiscloseOrgCompute)
}

// execSourceRE is the shape of a cell's Source: a repo-relative Go file,
// then what in it grounds the cell.
var execSourceRE = regexp.MustCompile(`^(cmd|internal)/[A-Za-z0-9_./-]+\.go: \S`)

// TestExecLimitColumnsLocalAndSelfHostedOnly: only local and self-hosted
// rows carry exec columns; every vendor-hosted and planned row is zero;
// every cell is in the closed vocabulary, a stated cell has a Source, and a
// Max comes only with a state.
func TestExecLimitColumnsLocalAndSelfHostedOnly(t *testing.T) {
	t.Parallel()
	for _, id := range vendorHostedRows {
		c, ok := Get(id)
		if !ok {
			t.Fatalf("vendor-hosted row %q is not in the registry", id)
		}
		if !c.Exec.Empty() {
			t.Errorf("%s: a vendor-hosted row states exec columns (D-14): %+v", id, c.Exec)
		}
	}
	carrying := 0
	for _, id := range IDs() {
		c, _ := Get(id)
		if c.Maturity == MaturityPlanned && !c.Exec.Empty() {
			t.Errorf("%s: a planned row states exec columns: %+v", id, c.Exec)
		}
		if c.Iso.Location != vocab.LocationLocal && !selfHosted(c) && !c.Exec.Empty() {
			t.Errorf("%s: a %s row that is not self-hosted states exec columns: %+v", id, c.Iso.Location, c.Exec)
		}
		if !c.Exec.Empty() {
			carrying++
		}
		for _, k := range ExecLimitKeys() {
			cell, _ := c.Exec.Limit(k)
			switch cell.State {
			case ExecLimitNone, ExecLimitEnforced, ExecLimitBestEffort:
			default:
				t.Errorf("%s %s: state %q is outside the vocabulary", id, k, cell.State)
			}
			if cell.Max < 0 {
				t.Errorf("%s %s: negative Max %d", id, k, cell.Max)
			}
			if cell.Max != 0 && cell.State == ExecLimitNone {
				t.Errorf("%s %s: Max %d without a state", id, k, cell.Max)
			}
			if cell.State != ExecLimitNone && cell.Source == "" {
				t.Errorf("%s %s: state %q with no Source", id, k, cell.State)
			}
			if cell.Source != "" && !execSourceRE.MatchString(cell.Source) {
				t.Errorf("%s %s: Source %q is not \"<repo-relative file>: <what>\"", id, k, cell.Source)
			}
		}
		for _, k := range ExecUsageKeys() {
			cell, _ := c.Exec.Usage(k)
			if cell.Measured && cell.Source == "" {
				t.Errorf("%s %s: measured with no Source", id, k)
			}
			if cell.Source != "" && !execSourceRE.MatchString(cell.Source) {
				t.Errorf("%s %s: Source %q is not \"<repo-relative file>: <what>\"", id, k, cell.Source)
			}
		}
	}
	if carrying == 0 {
		t.Fatal("no row states exec columns: the table was not filled")
	}
}

// TestExecColumnsGroundedCells pins the stated cells, one case per cell:
// what each row's own driver holds or measures (the grounding is the
// cell's Source). A row not listed here states only explanatory cells, or
// none.
func TestExecColumnsGroundedCells(t *testing.T) {
	t.Parallel()
	limits := []struct {
		id, key string
		state   ExecLimitState
		max     int64
	}{
		{BackendOCIRunc, ExecLimitPids, ExecLimitEnforced, 4096},
		{BackendOCIRunsc, ExecLimitPids, ExecLimitNone, 0},
		{BackendCloudHypervisor, ExecLimitMemoryBytes, ExecLimitEnforced, 262144 << 20},
		{BackendCloudHypervisor, ExecLimitCPUMS, ExecLimitNone, 0},
		{BackendAppleContainer, ExecLimitMemoryBytes, ExecLimitEnforced, 262144 << 20},
		{BackendAppleContainer, ExecLimitCPUMS, ExecLimitNone, 0},
		{BackendHCS, ExecLimitMemoryBytes, ExecLimitEnforced, 0},
		{BackendHCS, ExecLimitCPUMS, ExecLimitNone, 0},
		{BackendOpenShellOrg, ExecLimitWallMS, ExecLimitBestEffort, 1440 * 60 * 1000},
		{BackendOpenShellOrg, ExecLimitMemoryBytes, ExecLimitBestEffort, 262144 << 20},
		{BackendOpenShellOrg, ExecLimitCPUMS, ExecLimitNone, 0},
	}
	for _, tc := range limits {
		c, _ := Get(tc.id)
		cell, ok := c.Exec.Limit(tc.key)
		if !ok || cell.State != tc.state || cell.Max != tc.max || cell.Source == "" {
			t.Errorf("%s %s = %+v, want state %q max %d with a Source", tc.id, tc.key, cell, tc.state, tc.max)
		}
	}
	// The only measurement a row's own driver makes: the org-hosted box's
	// run minutes.
	for _, id := range IDs() {
		c, _ := Get(id)
		for _, k := range ExecUsageKeys() {
			cell, _ := c.Exec.Usage(k)
			want := id == BackendOpenShellOrg && k == ExecUsageWallMS
			if cell.Measured != want {
				t.Errorf("%s %s measured = %v, want %v", id, k, cell.Measured, want)
			}
		}
	}
	// A CPU count is never a cpu_ms cap.
	for _, id := range IDs() {
		c, _ := Get(id)
		if c.Exec.CPUMS.State != ExecLimitNone || c.Exec.CPUMS.Max != 0 {
			t.Errorf("%s: cpu_ms states %+v; no row's driver holds CPU time", id, c.Exec.CPUMS)
		}
	}
}
