package dashapi

import (
	"context"
	"errors"
)

// securityhosts.go is the dashboard seam of the Infrastructure security
// page's Hosts card (component security.scan.host, security gap closure
// plan lane C1). Plain types only: the dashboard never runs ssh or the scan
// child; cmd/observer injects the funcs (security_scan_host_dashboard.go).

// The refusals a SecurityHosts.Scan returns, wrapped; the dashboard maps
// each to its status with errors.Is.
var (
	// ErrHostNotSelected: security.scan.host (or what it needs) is not
	// selected on this node.
	ErrHostNotSelected = errors.New("the security.scan.host component is not selected")
	// ErrHostBadTarget: the SSH alias or the folder was refused.
	ErrHostBadTarget = errors.New("the host to scan was refused")
	// ErrHostBusy: another dependency scan is running.
	ErrHostBusy = errors.New("another scan is running")
)

// HostState is the Hosts card's state.
type HostState struct {
	// Selected: security.scan.host and what it needs are selected.
	Selected bool `json:"selected"`
	// Compiled: the component is in this build.
	Compiled bool `json:"compiled"`
	// Distributions are the releases a host can be matched against, one
	// entry per system ("Debian 11, 12 and 13"); anything else reads "not
	// scanned".
	Distributions []string `json:"distributions"`
	// FolderCommand is the fixed read-only command a person runs on a host
	// without SSH access to collect the files the folder scan reads.
	FolderCommand string `json:"folder_command"`
	// Fixes are the card's reasons with their fixes (the components it
	// needs, an ssh command missing on this machine).
	Fixes []Fix `json:"fixes"`
}

// HostScanRequest is one scan the person started: Target "local" (this
// machine), "ssh" (SSH names the alias from the person's own ssh config)
// or "folder" (Folder names the collected files).
type HostScanRequest struct {
	Target string `json:"target"`
	SSH    string `json:"ssh,omitempty"`
	Folder string `json:"folder,omitempty"`
}

// HostScanResult is a finished host scan, in Observer's own words.
type HostScanResult struct {
	RootHash string `json:"root_hash"`
	Label    string `json:"label"`
	Release  string `json:"release,omitempty"`
	Kernel   string `json:"kernel,omitempty"`
	// Outcome is the run's outcome (clean, findings, unknown, not_scanned,
	// failed) and Reason its closed reason; ReasonText the reason in words.
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
	ReasonText string `json:"reason_text,omitempty"`
	// Action is what can fix the reason, in words ("" when nothing the
	// person can do here does); DownloadAgain is set when the action is
	// downloading the release database again.
	Action        string `json:"action,omitempty"`
	DownloadAgain bool   `json:"download_again,omitempty"`
	Findings      int    `json:"findings"`
	New           int    `json:"new"`
	Closed        int    `json:"closed"`
	// FixNow and NoFix split Findings: those with a fixed version to move
	// to, and those no advisory names one for yet.
	FixNow int      `json:"fix_now"`
	NoFix  int      `json:"no_fix"`
	Notes  []string `json:"notes,omitempty"`
	// Database names the release database the host needed, when that
	// database is why it was not scanned.
	Database *HostDatabase `json:"database,omitempty"`
	// Fix is the reason's fix when the host was not scanned.
	Fix *Fix `json:"fix,omitempty"`
}

// HostDatabase is a missing release database in Observer's own words: the
// release, its file, where it comes from and what to do. Accept is set
// when the person's one accept of the OS release databases (Code security,
// Scanners) downloads it; the page links there and never accepts itself.
type HostDatabase struct {
	Release string `json:"release"`
	File    string `json:"file"`
	Source  string `json:"source"`
	Help    string `json:"help"`
	Accept  bool   `json:"accept,omitempty"`
}

// SecurityHosts is the Hosts card's seam. Nil answers 404 on
// /api/security/hosts*.
type SecurityHosts struct {
	State func(ctx context.Context) HostState
	Scan  func(ctx context.Context, req HostScanRequest) (HostScanResult, error)
}
