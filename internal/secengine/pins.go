package secengine

import (
	_ "embed"
	"strings"
)

// The engine and the versions it is pinned at.
const (
	// Engine names the engine.
	Engine = "opengrep"
	// TestedVersion is the version the driver is measured against (lane
	// S1a, 2026-12-15): its flags, exit codes and SARIF and JSON shapes are
	// what the driver relies on, checked against the labelled corpus with
	// the same rule pack as 1.30.1 (docs/code-rules-precision.md).
	TestedVersion = "2.1.0"
	// PreviousVersion is the version pinned before TestedVersion (JSP-8). An
	// install of it still runs verified on linux amd64, the one platform it
	// was pinned on, until the guided install replaces it.
	PreviousVersion = "1.30.1"
	// MinVersion: an older Opengrep is refused.
	MinVersion = PreviousVersion
	// Issuer is the OIDC issuer of Opengrep's keyless signatures.
	Issuer = "https://token.actions.githubusercontent.com"
	// workflowIdentity is the release workflow's certificate identity
	// without its ref.
	workflowIdentity = "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@"
	// releaseBase is the vendor's release download base.
	releaseBase = "https://github.com/opengrep/opengrep/releases/download/v"
	// sourceBase is the vendor's source tree at a tag (the LGPL-2.1 source
	// link shipped beside every copy).
	sourceBase = "https://github.com/opengrep/opengrep/tree/v"
)

// Identity is the pinned signing identity of a version. 1.x releases were
// signed from a release branch (JSP-8: rolling-release.yml at
// refs/heads/release-v<version>); 2.x releases are dispatched from main
// (the 2.1.0 certificates, read 2026-12-15: rolling-release.yml at
// refs/heads/main, source commit 68a00d2db5c33efc871c59524053887280f2cd7c).
// The node never relies on the identity alone: it checks the digest a full
// verification recorded.
func Identity(version string) string {
	if v := ParseVersion(version); v != nil && v[0] >= 2 {
		return workflowIdentity + "refs/heads/main"
	}
	return workflowIdentity + "refs/heads/release-v" + strings.TrimPrefix(strings.TrimSpace(version), "v")
}

// SourceURL is the vendor's source tree of a version (LGPL-2.1 section 6:
// the source link shipped beside each copy).
func SourceURL(version string) string {
	return sourceBase + strings.TrimPrefix(strings.TrimSpace(version), "v")
}

// licenceText is Opengrep's LICENSE file at v2.1.0, unmodified (sha256
// 20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331).
//
//go:embed licence/LGPL-2.1.txt
var licenceText []byte

// LicenceText returns the LGPL-2.1 text shipped beside every copy of the
// engine Observer installs or mirrors.
func LicenceText() []byte { return append([]byte(nil), licenceText...) }

// The notice files written beside an installed or mirrored engine.
const (
	LicenceFile = "opengrep-LICENSE-LGPL-2.1.txt"
	SourceFile  = "opengrep-SOURCE.txt"
)

// SourceNotice is the text of SourceFile for a pin: what the copy is,
// that it is unmodified, and where its source is.
func SourceNotice(p Pin) string {
	return "Opengrep " + p.Version + " (" + p.Asset + ", sha256 " + p.SHA256 + ") is the vendor's release, unmodified.\n" +
		"Licence: LGPL-2.1, text in " + LicenceFile + ".\n" +
		"Source: " + SourceURL(p.Version) + "\n" +
		"Release: " + p.URL() + "\n"
}

// PinStatus says whether a platform has a digest.
type PinStatus string

// The PinStatus values.
const (
	// PinPinned: a digest recorded after verification.
	PinPinned PinStatus = "pinned"
	// PinOwed: no digest yet (the platform's live check is owed); refused
	// as driver_unverified until a pin or a manifest fills it.
	PinOwed PinStatus = "pin_owed"
)

// ArchiveZip is the Archive value of a zip release asset.
const ArchiveZip = "zip"

// Member is one file of an archive asset, by its name in the archive.
type Member struct {
	Name   string
	SHA256 string
	Bytes  int64
}

// Pin is one platform's release asset.
type Pin struct {
	Version string
	OS      string
	Arch    string
	// Asset is the release file name (read from the release workflow at
	// the tag).
	Asset  string
	SHA256 string
	Status PinStatus
	// Source says where the pin came from: "compiled" or "manifest".
	Source string
	// SizeBytes is the asset's exact size when known (0: about only). A
	// guided install refuses a download of any other size.
	SizeBytes int64
	// ApproxBytes is the asset's size, about, as the install consent states
	// it before anything is downloaded (0: not known).
	ApproxBytes int64
	// TreeBytes and TreeFiles are what the engine puts on disk beside the
	// download: the cache tree a self-extracting bundle unpacks on its
	// first run, or an archive's members (0: nothing, or not measured).
	TreeBytes int64
	TreeFiles int
	// SelfExtracting is a 1.x bundle that unpacks a tree into its cache on
	// its first run (the companion tree record, X9). 2.x is a native
	// program and unpacks nothing.
	SelfExtracting bool
	// Archive is ArchiveZip when the asset is an archive the install
	// unpacks into the scanner directory ("" for a bare program).
	Archive string
	// Program is the archive member the driver runs; Companions are the
	// other members, which the program loads from its own directory (the
	// Windows DLLs). The runner checks each companion's digest before every
	// run.
	Program    Member
	Companions []Member
}

// URL is the vendor download URL of the pin's asset.
func (p Pin) URL() string { return releaseBase + p.Version + "/" + p.Asset }

// RunDigest is the digest of the program the driver runs: the asset's own
// for a bare program, the program member's for an archive ("" when the
// archive's members are not known).
func (p Pin) RunDigest() string {
	if p.Archive != "" {
		return strings.ToLower(p.Program.SHA256)
	}
	return strings.ToLower(p.SHA256)
}

// Members are the files an archive pin unpacks, program first.
func (p Pin) Members() []Member {
	if p.Archive == "" || p.Program.Name == "" {
		return nil
	}
	return append([]Member{p.Program}, p.Companions...)
}

// compiledPins is the pin table. 2.1.0 on every release platform: each
// asset's sha256 and size read from the vendor's release on 2026-12-15, its
// keyless signature pre-checked offline against the embedded Fulcio roots
// with the identity and issuer above (lane S1a; the full online Rekor check
// of the same five assets is ci.yml's opengrep-pins job). 1.30.1 stays on
// linux amd64 only, JSP-8's digest, so an install of it keeps running.
var compiledPins = []Pin{
	{Version: TestedVersion, OS: "linux", Arch: "amd64", Asset: "opengrep_linux_x86", SHA256: "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974", Status: PinPinned, Source: "compiled", SizeBytes: 161_695_104, ApproxBytes: 161_695_104},
	{Version: TestedVersion, OS: "linux", Arch: "arm64", Asset: "opengrep_linux_aarch64", SHA256: "3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092", Status: PinPinned, Source: "compiled", SizeBytes: 165_911_416, ApproxBytes: 165_911_416},
	{Version: TestedVersion, OS: "darwin", Arch: "arm64", Asset: "opengrep_osx_arm64", SHA256: "0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd", Status: PinPinned, Source: "compiled", SizeBytes: 175_536_424, ApproxBytes: 175_536_424},
	{Version: TestedVersion, OS: "darwin", Arch: "amd64", Asset: "opengrep_osx_x86", SHA256: "4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da", Status: PinPinned, Source: "compiled", SizeBytes: 167_123_072, ApproxBytes: 167_123_072},
	{
		Version: TestedVersion, OS: "windows", Arch: "amd64", Asset: "opengrep_windows_x86.zip", SHA256: "de250811f7209619e4fdafff55e5f13cb24a70c9cb0ea86435c2c92393ea04ab", SizeBytes: 44_150_190,
		Status: PinPinned, Source: "compiled", ApproxBytes: 44_150_190, TreeBytes: 209_103_264, TreeFiles: 7,
		Archive: ArchiveZip,
		Program: Member{Name: "opengrep.exe", SHA256: "fae553cdfd1badcb30a480ec5c47e3e14355744167bff4303dc45ab436253e7a", Bytes: 204_674_378},
		Companions: []Member{
			{Name: "libgcc_s_seh-1.dll", SHA256: "645763b1b6f52c6a755444dfb781e6a606e1fda3061b2a3d9806780bb3dc54b4", Bytes: 113_664},
			{Name: "libgmp-10.dll", SHA256: "c188e570157c109181e6788c2837fcead79747a7b10209cd82ebf5365787f508", Bytes: 654_867},
			{Name: "libpcre2-8-0.dll", SHA256: "563cb7436d6eba69b18080557bacaa5f620789a3b7a528a6eb2f8fad485e3dea", Bytes: 713_747},
			{Name: "libstdc++-6.dll", SHA256: "6244b77e3635c735ec7d463dcd748beef08a7e6facfa6e47e5463f388fa3b178", Bytes: 2_159_616},
			{Name: "libwinpthread-1.dll", SHA256: "fe0259c7c8bf875cce79dc63f7af2c350138e77e60c51cb44d35aaee4d45e3ee", Bytes: 57_875},
			{Name: "libzstd-1.dll", SHA256: "1838f5de8eeac170af6901addf319c69fa70fad341b4a7b2fc73189bbbfa317b", Bytes: 729_117},
		},
	},
	{Version: PreviousVersion, OS: "linux", Arch: "amd64", Asset: "opengrep_manylinux_x86", SHA256: "d3195b9d8d5ae93179f6aa5f5daaba6a920a5a09d38c5d5ae5e60924050210c4", Status: PinPinned, Source: "compiled", ApproxBytes: 46_600_000, TreeBytes: 246_000_000, TreeFiles: 102, SelfExtracting: true},
}

// CompiledPins returns a copy of the pin table.
func CompiledPins() []Pin { return append([]Pin(nil), compiledPins...) }

// CompiledPin returns the newest compiled pin of a platform: the one a
// guided install fetches.
func CompiledPin(goos, goarch string) (Pin, bool) {
	var best Pin
	ok := false
	for _, p := range compiledPins {
		if p.OS == goos && p.Arch == goarch && (!ok || CompareVersions(p.Version, best.Version) > 0) {
			best, ok = p, true
		}
	}
	return best, ok
}

// compiledFor returns every compiled pin of a platform.
func compiledFor(goos, goarch string) []Pin {
	var out []Pin
	for _, p := range compiledPins {
		if p.OS == goos && p.Arch == goarch {
			out = append(out, p)
		}
	}
	return out
}

// compiledArchive returns the compiled archive pin whose asset digest is
// sha256: what a manifest's archive entry holds is known only from it.
func compiledArchive(sha256 string) (Pin, bool) {
	for _, p := range compiledPins {
		if p.Archive != "" && strings.EqualFold(p.SHA256, sha256) {
			return p, true
		}
	}
	return Pin{}, false
}
