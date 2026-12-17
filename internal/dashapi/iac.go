package dashapi

import (
	"context"

	"github.com/marmutapp/superbased-observer/internal/dlprogress"
)

// IaCScannerRow is one IaC engine's row on the Code security page's
// data-driven Scanners card (lane GATES-SEC): the same fields every driver
// row carries there.
type IaCScannerRow struct {
	Component string   `json:"component"`
	Driver    string   `json:"driver"`
	Kind      string   `json:"kind"`
	Compiled  bool     `json:"compiled"`
	Platform  string   `json:"platform"`
	Beta      bool     `json:"beta"`
	Note      string   `json:"note"`
	Labels    []string `json:"labels"`
	Selected  bool     `json:"selected"`
	// Install is the plan the dialog shows (empty when no guided install
	// applies): the pin, its size and the consent text.
	InstallPin     string `json:"install_pin,omitempty"`
	InstallBytes   int64  `json:"install_bytes,omitempty"`
	InstallConsent string `json:"install_consent,omitempty"`
	InstallBlocked string `json:"install_blocked,omitempty"`
	// InstallBlockedCode is InstallBlocked's reason code (seciac Block*), the
	// key of the page's table of fixes.
	InstallBlockedCode string `json:"install_blocked_code,omitempty"`
	Installed          bool   `json:"installed"`
	// OS is the daemon's operating system (GOOS), for the page's
	// build-it-yourself command (an engine with no release to install).
	OS string `json:"os,omitempty"`
	// SelfBuildDir is the folder Observer reads the engine from (its
	// guided-install folder), set only for an engine whose vendor publishes
	// no release to install (seciac.BlockNoVendorRelease): a build from
	// source placed there, with its rules beside it, is what Observer finds.
	SelfBuildDir string `json:"self_build_dir,omitempty"`
	// UnpinnedAllowed is the engine's local allow_unpinned key in force (an
	// individual node only): without it a binary no pin vouches for, such
	// as a build from source, is refused.
	UnpinnedAllowed bool `json:"unpinned_allowed,omitempty"`
	// Download is the dashboard install's download: bytes done of the
	// total, or how it ended; nil when none ran in this process.
	Download *dlprogress.Progress `json:"download,omitempty"`
}

// IaC is the IaC engines' seam (components security.scan.trivy and
// security.scan.kics, lane GATES-SEC). Rows never start a process and, for
// an engine that is not selected, read nothing but the selection. Install
// records the developer's consent for the pin the dialog showed (sha256)
// and installs; a changed pin is refused. Nil answers 404 on
// /api/security/iac/install.
type IaC struct {
	Rows    func(ctx context.Context) []IaCScannerRow
	Install func(ctx context.Context, engine, sha256 string) error
	// Cancel stops the engine's running download (POST {"engine",
	// "cancel":true}); nil answers 404 for it.
	Cancel func(ctx context.Context, engine string) error
}
