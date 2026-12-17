package dashapi

import (
	"fmt"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/dlprogress"
)

// OSVScannerInstall is the vendor install offer of osv-scanner (the
// security.scan.osv driver): the vendor's own channels, shown for the
// developer to run. Observer runs none of them; its own guided install of the
// pinned release (D-766 lifted by the operator for v1.49.2) is OSVScannerStatus.
// It is the one owner of the offer: `observer security scan install-osv-scanner
// --how` prints Text(), and the Code security page's Scanners card shows the same
// ways under the osv-scanner row's "How to install" (GET /api/security/scanners),
// so the two never drift.
type OSVScannerInstall struct {
	// Intro is the sentence before the ways; DocsURL the vendor's
	// installation page.
	Intro   string `json:"intro"`
	DocsURL string `json:"docs_url"`
	// Ways are the install channels, in the order they are offered.
	Ways []OSVScannerInstallWay `json:"ways"`
	// Outro says what happens until osv-scanner is installed.
	Outro string `json:"outro"`
}

// OSVScannerInstallWay is one install channel: a command to copy, or a
// download (URL) with the check to make on it.
type OSVScannerInstallWay struct {
	Label   string `json:"label"`
	Command string `json:"command,omitempty"`
	URL     string `json:"url,omitempty"`
	Note    string `json:"note,omitempty"`
}

// osvScannerModule is osv-scanner's Go module path (major version 2).
const osvScannerModule = "github.com/google/osv-scanner/v2/cmd/osv-scanner"

// NewOSVScannerInstall returns the offer for the reviewed osv-scanner
// release version (without a leading "v", depscan.OSVScannerMinVersion)
// and that release's linux amd64 sha256 (depscan.OSVScannerLinuxAMD64).
func NewOSVScannerInstall(version, linuxAMD64SHA256 string) OSVScannerInstall {
	tag := "v" + strings.TrimPrefix(version, "v")
	return OSVScannerInstall{
		Intro:   "osv-scanner is not bundled with Observer. Install the pinned release with Install, or install it yourself from the vendor",
		DocsURL: "https://google.github.io/osv-scanner/installation/",
		Ways: []OSVScannerInstallWay{
			{Label: "With Go", Command: "go install " + osvScannerModule + "@" + tag},
			{Label: "With Homebrew", Command: "brew install osv-scanner", Note: "macOS or Linux with Homebrew"},
			{
				Label: "A release binary", URL: "https://github.com/google/osv-scanner/releases/tag/" + tag,
				Note: "check it against the release's osv-scanner_SHA256SUMS; linux amd64 sha256 " + linuxAMD64SHA256,
			},
		},
		Outro: "Observer downloads osv-scanner only when you accept its install. Until osv-scanner is on this machine, the driver starts no process and every project's dependencies show as \"not scanned\".",
	}
}

// Text renders the offer as the CLI prints it.
func (o OSVScannerInstall) Text() string {
	var b strings.Builder
	b.WriteString(o.Intro)
	if o.DocsURL != "" {
		b.WriteString(" (" + o.DocsURL + ")")
	}
	b.WriteString(", for example:\n\n")
	for _, w := range o.Ways {
		switch {
		case w.Command != "":
			b.WriteString("  " + w.Command)
			if w.Note != "" {
				b.WriteString("   (" + w.Note + ")")
			}
			b.WriteString("\n")
		default:
			b.WriteString("  " + lowerFirst(w.Label))
			if w.URL != "" {
				b.WriteString(" from " + w.URL)
			}
			b.WriteString("\n")
			if w.Note != "" {
				b.WriteString("    (" + w.Note + ")\n")
			}
		}
	}
	b.WriteString("\n" + o.Outro + "\n")
	return b.String()
}

// lowerFirst lowers a label's first letter for use inside a sentence.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// OSVScannerStatus is osv-scanner's guided install as GET
// /api/security/scanners/osv-scanner answers it: the pinned release a download
// fetches on this platform, whether the pinned build is installed, the install job,
// and, on a machine that may not download it, why. The Scanners card and the box
// assessment dialog both read it.
type OSVScannerStatus struct {
	Version string `json:"version"`
	// Asset is the release file this platform downloads ("" when none is pinned
	// for it); URL its address and SHA256 its reviewed digest.
	Asset  string `json:"asset,omitempty"`
	URL    string `json:"url,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	// Bytes caps the download; About is the size the consent names.
	Bytes int64  `json:"bytes,omitempty"`
	About string `json:"about,omitempty"`
	// Installed: the guided install holds the pinned build. Unverified: a file
	// is there that is not the pin (an install replaces it).
	Installed  bool `json:"installed"`
	Unverified bool `json:"unverified,omitempty"`
	// Elsewhere is another osv-scanner this machine finds (the PATH), "" when
	// none; the guided install is used before it once installed.
	Elsewhere string `json:"elsewhere,omitempty"`
	// Path is where the guided install puts the program.
	Path       string `json:"path,omitempty"`
	Installing bool   `json:"installing"`
	LastError  string `json:"last_error,omitempty"`
	// Blocked says why this machine may not download it ("" when it may).
	Blocked string `json:"blocked,omitempty"`
	// BlockedCode is Blocked's reason code (the engine family's codes:
	// managed_node_uses_org_mirror, pin_owed, no_download_lane), the key of
	// the page's table of fixes.
	BlockedCode string `json:"blocked_code,omitempty"`
	ConsentText string `json:"consent_text,omitempty"`
	// Download is the install's download: bytes done of the total, or how
	// it ended; nil when none ran in this process.
	Download *dlprogress.Progress `json:"download,omitempty"`
}

// OSVScannerPinChanged refuses an accept of a pin that is not the current one.
type OSVScannerPinChanged struct{ SHA256 string }

func (e *OSVScannerPinChanged) Error() string {
	return fmt.Sprintf("the osv-scanner pin changed; accept the current one (sha256 %s)", e.SHA256)
}
