package depscan

import (
	"fmt"
	"sort"
	"strings"
)

// osimage.go is the pure core of route A of phase OS-2 (OS and CI
// vulnerability scanning plan sections 6.3 and 6.6.1, spike JSP-OS): an
// image's OS packages (dpkg, apk, rpm) matched against one release's
// stripped OSV export in the scan child. One image is one release, so an
// image run has exactly one ecosystem: the release's (an OSImageRequest's
// Ecosystem, "Debian:12", "Ubuntu:24.04:LTS"). It holds, as tables:
//
//   - the per-release canary table (a release with no row is "not
//     scanned: no_canary", never clean);
//   - the kernel rule (kernelRules): kernel packages are left out of the
//     match, counted and named;
//   - the release outcome table (DecideOSRelease) and the run notes.

// KindOSImage is ChildRequest.Kind for an image's OS packages.
const KindOSImage = "os_image"

// KindSBOM is ChildRequest.Kind for the packages an SBOM file lists
// (ChildRequest.Packages), matched without extraction.
const KindSBOM = "sbom"

// SBOMID is the driver id an SBOM-file run is recorded under: never
// ScalibrID, so a supplied SBOM never reads as the project's own scan in
// the coverage views (an empty SBOM proves nothing about the project).
const SBOMID = "sbom-import"

// OSImageRequest names the one release an image run matches.
type OSImageRequest struct {
	// Ecosystem is the release's OSV ecosystem label, the one findings and
	// coverage carry ("Debian:12", "Ubuntu:24.04:LTS", "Alpine:v3.20",
	// "Red Hat:enterprise_linux:9", "Rocky Linux:9").
	Ecosystem string `json:"ecosystem"`
	// Base is the OSV base ecosystem the release's file is linked under
	// ("Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux").
	Base string `json:"base"`
	// RPM: the release's packages come from an rpm database, which the
	// rpm extractor cannot read on Windows.
	RPM bool `json:"rpm,omitempty"`
	// Epoch is the installed release database's epoch ("" when none is
	// installed: the release is then not matched).
	Epoch string `json:"epoch,omitempty"`
	// RunningKernel is the release of the kernel a scanned host is running
	// (`uname -r`), set by a host scan only: that kernel's packages are
	// matched, every other kernel package is left out. "" for an image (it
	// runs its host's kernel, so all of its kernel packages are left out).
	RunningKernel string `json:"running_kernel,omitempty"`
}

// The OS image reasons (EcoResult.Reason and run reasons), beside the
// shared vocabulary in types.go.
const (
	// ReasonNoOSCanary: the release has no canary row, so no run can prove
	// its database loaded.
	ReasonNoOSCanary = "no_canary"
	// ReasonRPMOnWindows: an rpm-based release on a Windows node, where the
	// rpm extractor is not built (upstream `//go:build !windows`).
	ReasonRPMOnWindows = "not_supported_on_windows"
	// ReasonNoOSRelease: the image has no os-release, so its release (and
	// the database that answers for it) is unknown.
	ReasonNoOSRelease = "no_os_release"
	// ReasonDistroNotSupported: os-release names a distribution outside the
	// release table.
	ReasonDistroNotSupported = "distribution_not_supported"
	// ReasonReleaseNotSupported: a supported distribution's release outside
	// the release table (an Ubuntu interim release, an end-of-life one).
	ReasonReleaseNotSupported = "release_not_supported"
	// ReasonFeedUnavailable and ReasonReleaseNotPublished: the release's
	// database could not be fetched (the feed is unreachable or
	// unverifiable), or the feed publishes no file for the release.
	ReasonFeedUnavailable     = "feed_unavailable"
	ReasonReleaseNotPublished = "release_not_published"
	// ReasonOtherRelease: a gap, an OS package of another release.
	ReasonOtherRelease = "other_release_package"
	// ReasonImageEntryRefused: a gap, a package database in the image the
	// layer reader could not use (a link, an unresolved hard link).
	ReasonImageEntryRefused = "image_entry_refused"
	// ReasonNoImagePackages: the image holds no package database the OS
	// extractors read.
	ReasonNoImagePackages = "no_os_packages"
	// ReasonDatabaseLinkFailed: the release's export could not be linked
	// into the scan's run directory (never copied), so nothing ran.
	ReasonDatabaseLinkFailed = "database_link_failed"
	// ReasonRecordsDropped: the release's second self-test failed: a
	// record of its own file that carries a severity block was not
	// returned for a package it names as affected, so the matcher dropped
	// records of that shape (osv-scalibr skips a record its schema binding
	// cannot read) and the release is not scanned, never clean.
	ReasonRecordsDropped = "self_test_records_dropped"
)

// KernelDropRule is the drop rule that leaves kernel packages out.
const KernelDropRule = "kernel_package"

// OSCanary is one release's self-test package: a binary package (with its
// source or origin name) at a version a well-known advisory of the
// release's own data flags, matched in the same run; a database that does
// not flag it did not load, or the facade's ecosystem repair did not hold,
// so the release is not scanned.
type OSCanary struct {
	// Kind is the package database it stands for: "deb", "apk" or "rpm".
	Kind string
	// Name is the binary package name.
	Name string
	// Source is the dpkg source or apk origin name the matcher uses (""
	// for rpm, whose advisories name binary packages).
	Source  string
	Version string
	// Advisory is the advisory it is known for (documentation and tests).
	Advisory string
	// Fixed is the version Advisory names as fixed: the release's file
	// must not flag it by Advisory, which proves the version ordering
	// and the backport handling (documentation and tests).
	Fixed string
}

// osCanaries is the per-release canary table, keyed by the release's
// ecosystem label: one row for every release in osvdb.OSReleases, so a
// release with a database can be scanned. A release with no row reads
// "not scanned: no_canary". Each row is a version the distribution
// really shipped (the fix of an earlier advisory) that the release's own
// stripped file flags by Advisory, and Fixed is that advisory's fix.
//
// Grounding: Debian 12, Ubuntu 24.04, Alpine 3.20, RHEL 9 and Rocky 9 in
// the JSP-OS spike (2026-11-04); the Ubuntu 24.04 row also proves the
// facade's ":LTS" repair, since SCALIBR's own "Ubuntu:24.04" matches
// nothing. The other twelve on 2026-12-15 (lane C1), against the files
// the publisher's own `vendorsign osvosexport` built from that day's OSV
// exports: each Version flagged by its Advisory, and each Fixed flagged
// by nothing in its file that day. The package is one every official
// image of the release installs (glibc, xz, openssl), so a scan of that
// image finds the advisory for real when it is unpatched.
// TestOSCanariesFlagTheirAdvisory (internal/secscan/scalibrfacade) checks
// every row against the published files (SBO_OS_RELEASE_FILES).
var osCanaries = map[string]OSCanary{
	"Debian:11":                   {Kind: "deb", Name: "libc6", Source: "glibc", Version: "2.31-13+deb11u13", Advisory: "DLA-4621-1", Fixed: "2.31-13+deb11u14"},
	"Debian:12":                   {Kind: "deb", Name: "libc6", Source: "glibc", Version: "2.36-9+deb12u2", Advisory: "DSA-5514-1", Fixed: "2.36-9+deb12u3"},
	"Debian:13":                   {Kind: "deb", Name: "liblzma5", Source: "xz-utils", Version: "5.8.1-1+deb13u1", Advisory: "DSA-6549-1", Fixed: "5.8.1-1+deb13u2"},
	"Ubuntu:20.04:LTS":            {Kind: "deb", Name: "libc6", Source: "glibc", Version: "2.31-0ubuntu9.17", Advisory: "USN-7541-1", Fixed: "2.31-0ubuntu9.18"},
	"Ubuntu:22.04:LTS":            {Kind: "deb", Name: "libc6", Source: "glibc", Version: "2.35-0ubuntu3.18", Advisory: "USN-9730-1", Fixed: "2.35-0ubuntu3.19"},
	"Ubuntu:24.04:LTS":            {Kind: "deb", Name: "libpcre2-8-0", Source: "pcre2", Version: "10.42-4ubuntu2.1", Advisory: "USN-8974-1", Fixed: "10.42-4ubuntu2.2"},
	"Ubuntu:26.04:LTS":            {Kind: "deb", Name: "libc6", Source: "glibc", Version: "2.43-2ubuntu2.7", Advisory: "USN-9730-1", Fixed: "2.43-2ubuntu2.8"},
	"Alpine:v3.20":                {Kind: "apk", Name: "libcrypto3", Source: "openssl", Version: "3.3.0-r0", Advisory: "ALPINE-CVE-2024-5535", Fixed: "3.3.1-r1"},
	"Alpine:v3.21":                {Kind: "apk", Name: "libcrypto3", Source: "openssl", Version: "3.3.7-r1", Advisory: "ALPINE-CVE-2026-35189", Fixed: "3.3.7-r2"},
	"Alpine:v3.22":                {Kind: "apk", Name: "libcrypto3", Source: "openssl", Version: "3.5.9-r2", Advisory: "ALPINE-CVE-2026-107494", Fixed: "3.5.10-r0"},
	"Alpine:v3.23":                {Kind: "apk", Name: "libcrypto3", Source: "openssl", Version: "3.5.9-r1", Advisory: "ALPINE-CVE-2026-107494", Fixed: "3.5.10-r0"},
	"Red Hat:enterprise_linux:8":  {Kind: "rpm", Name: "glibc", Version: "2.28-251.el8_10.53", Advisory: "RHSA-2026:110773", Fixed: "2.28-251.el8_10.55"},
	"Red Hat:enterprise_linux:9":  {Kind: "rpm", Name: "glib2", Version: "2.68.4-11.el9", Advisory: "RHSA-2024:6464", Fixed: "2.68.4-14.el9_4.1"},
	"Red Hat:enterprise_linux:10": {Kind: "rpm", Name: "glibc", Version: "2.39-147.el10_3", Advisory: "RHSA-2026:110775", Fixed: "2.39-147.el10_3.2"},
	"Rocky Linux:8":               {Kind: "rpm", Name: "glibc", Version: "2.28-251.el8_10.53", Advisory: "RLSA-2026:110773", Fixed: "2.28-251.el8_10.55"},
	"Rocky Linux:9":               {Kind: "rpm", Name: "glib2", Version: "2.68.4-11.el9", Advisory: "RLSA-2024:6464", Fixed: "2.68.4-14.el9_4.1"},
	"Rocky Linux:10":              {Kind: "rpm", Name: "glibc", Version: "2.39-147.el10_3", Advisory: "RLSA-2026:110775", Fixed: "2.39-147.el10_3.2"},
}

// OSCanaryFor returns a release's canary.
func OSCanaryFor(ecosystem string) (OSCanary, bool) {
	c, ok := osCanaries[ecosystem]
	return c, ok
}

// OSCanaryEcosystems returns the releases that have a canary, sorted.
func OSCanaryEcosystems() []string { return SortedEcosystems(osCanaries) }

// IsOSPackage reports whether p came from an OS package extractor
// (SCALIBR's os/dpkg, os/apk, os/rpm).
func IsOSPackage(p Package) bool { return strings.HasPrefix(p.Extractor, "os/") }

// binaryName is an OS package's binary name.
func binaryName(p Package) string {
	if p.Binary != "" {
		return p.Binary
	}
	return p.Name
}

// kernelRule is one row of the kernel table: a package it matches is a
// kernel package.
type kernelRule struct {
	Name  string
	Match func(binary, source string) bool
}

func prefix(p string) func(string, string) bool {
	return func(b, _ string) bool { return strings.HasPrefix(b, p) }
}

// kernelRules: a container image runs its host's kernel, so its kernel
// headers, images and modules are not the image's vulnerabilities, and
// one of them (linux-libc-dev, source linux, about 10,000 kernel records)
// drove a stripped Ubuntu match past 3.5 GB (spike JSP-OS S6).
var kernelRules = []kernelRule{
	{Name: "linux-libc-dev", Match: func(b, _ string) bool { return b == "linux-libc-dev" }},
	{Name: "linux-headers-*", Match: prefix("linux-headers-")},
	{Name: "linux-image-*", Match: prefix("linux-image-")},
	{Name: "linux-modules-*", Match: prefix("linux-modules-")},
	{Name: "source linux", Match: func(_, s string) bool { return s == "linux" }},
	{Name: "kernel (rpm)", Match: func(b, _ string) bool { return b == "kernel" || strings.HasPrefix(b, "kernel-") }},
}

// KernelPackage reports whether an OS package is a kernel package
// (kernelRules); never true for a language package.
func KernelPackage(p Package) bool {
	if !IsOSPackage(p) {
		return false
	}
	b := binaryName(p)
	// Name is the match name: the source (or origin) when it differs from
	// the binary, else the binary itself.
	src := p.Name
	for _, r := range kernelRules {
		if r.Match(b, src) {
			return true
		}
	}
	return false
}

// runningKernelRules say whether a kernel package belongs to the running
// kernel release, walked top-down (the first row whose Kind matches the
// package decides):
//
//   - a Debian or Ubuntu kernel package carries the release in its binary
//     name ("linux-image-6.1.0-18-amd64" for 6.1.0-18-amd64, and
//     "linux-headers-6.8.0-45" for 6.8.0-45-generic);
//   - an rpm kernel package's version-release is the release without its
//     architecture ("5.14.0-362.8.1.el9_3" for 5.14.0-362.8.1.el9_3.x86_64).
var runningKernelRules = []struct {
	Name  string
	Kind  func(p Package) bool
	Match func(p Package, release string) bool
}{
	{
		Name: "dpkg binary name", Kind: func(p Package) bool { return strings.HasPrefix(binaryName(p), "linux-") },
		Match: func(p Package, release string) bool {
			b := binaryName(p)
			if strings.HasSuffix(b, "-"+release) {
				return true
			}
			// The flavour-less headers ("linux-headers-6.8.0-45") of a
			// flavoured release ("6.8.0-45-generic").
			if i := strings.LastIndexByte(release, '-'); i > 0 && strings.Count(release, "-") >= 2 {
				return strings.HasSuffix(b, "-"+release[:i])
			}
			return false
		},
	},
	{
		Name: "rpm version-release", Kind: func(p Package) bool { b := binaryName(p); return b == "kernel" || strings.HasPrefix(b, "kernel-") },
		Match: func(p Package, release string) bool {
			v := p.Version
			if _, after, ok := strings.Cut(v, ":"); ok {
				v = after
			}
			return v != "" && (release == v || strings.HasPrefix(release, v+"."))
		},
	},
}

// MarkRunningKernel marks the kernel packages of the running kernel
// release (runningKernelRules) so the drop table keeps them; release ""
// marks nothing. It returns how many it marked.
func MarkRunningKernel(pkgs []Package, release string) int {
	if release == "" {
		return 0
	}
	n := 0
	for i := range pkgs {
		if !KernelPackage(pkgs[i]) {
			continue
		}
		for _, r := range runningKernelRules {
			if !r.Kind(pkgs[i]) {
				continue
			}
			if r.Match(pkgs[i], release) {
				pkgs[i].RunningKernel = true
				n++
			}
			break
		}
	}
	return n
}

// HostKernelNote is a host scan's kernel note: which kernel was checked
// and that the other installed kernels were not. Never silent: every
// kernel package left out is counted.
func HostKernelNote(pkgs []Package, release string) string {
	var running, other []string
	seen := map[string]bool{}
	for _, p := range pkgs {
		if !KernelPackage(p) || seen[binaryName(p)] {
			continue
		}
		seen[binaryName(p)] = true
		if p.RunningKernel {
			running = append(running, binaryName(p))
		} else {
			other = append(other, binaryName(p))
		}
	}
	sort.Strings(running)
	sort.Strings(other)
	left := ""
	if len(other) > 0 {
		names := other
		more := ""
		if len(names) > maxNamedKernel {
			more = fmt.Sprintf(" and %d more", len(names)-maxNamedKernel)
			names = names[:maxNamedKernel]
		}
		left = fmt.Sprintf(" Other installed kernels and kernel packages were not checked: %d left out (%s%s).", len(other), strings.Join(names, ", "), more)
	}
	switch {
	case release == "":
		return KernelNotePrefix + ": the running kernel could not be read, so no kernel package was checked." + left
	case len(running) == 0:
		return fmt.Sprintf("%s: the running kernel %s is not an installed package this scan could read, so it was not checked.%s", KernelNotePrefix, release, left)
	}
	return fmt.Sprintf("%s: the running kernel %s was checked (%s).%s", KernelNotePrefix, release, strings.Join(running, ", "), left)
}

// KernelNotePrefix starts the run note naming the kernel packages left out.
const KernelNotePrefix = "Kernel packages"

// maxNamedKernel caps the names a kernel note lists.
const maxNamedKernel = 20

// KernelNote is the run note for the kernel packages of pkgs the drop table
// left out: their count and binary names (sorted, at most 20, "and N
// more"), "" when there are none. Never silent: a left-out package is
// always counted here.
func KernelNote(pkgs []Package) string {
	seen := map[string]bool{}
	for _, p := range pkgs {
		if KernelPackage(p) {
			seen[binaryName(p)] = true
		}
	}
	if len(seen) == 0 {
		return ""
	}
	names := SortedEcosystems(seen)
	more := ""
	if len(names) > maxNamedKernel {
		more = fmt.Sprintf(" and %d more", len(names)-maxNamedKernel)
		names = names[:maxNamedKernel]
	}
	n := 0
	for _, p := range pkgs {
		if KernelPackage(p) {
			n++
		}
	}
	noun := "kernel packages"
	if n == 1 {
		noun = "kernel package"
	}
	return fmt.Sprintf("%s: %d %s left out: a container does not run its own kernel (%s%s).", KernelNotePrefix, n, noun, strings.Join(names, ", "), more)
}

// The OS release notes' fixed prefixes (RunLabels reads them).
const (
	// FixedOnlyPrefix: the distribution publishes fixed issues only.
	FixedOnlyPrefix = "Fixed issues only"
	// KnownGapPrefix: advisories OSV does not carry for the release.
	KnownGapPrefix = "Known gap"
)

// OSReleaseNotes are an image run's release notes: "fixed issues only" for
// a distribution that publishes fixed issues only (Alpine, the Red Hat
// family), and the release row's known-gap sentence (a fixed sentence of
// the release table, never engine text).
func OSReleaseNotes(fixedOnly bool, knownGap string) []string {
	var out []string
	if fixedOnly {
		out = append(out, FixedOnlyPrefix+": this distribution publishes fixed issues only, so a clean result says nothing about unfixed ones.")
	}
	if knownGap != "" {
		out = append(out, KnownGapPrefix+": "+strings.TrimSuffix(knownGap, ".")+".")
	}
	return out
}

// OSFacts is what an image run observed for its release.
type OSFacts struct {
	// RPMOnWindows: an rpm-based release on a Windows node.
	RPMOnWindows bool
	// Compiled: the OS extractors are linked into this build.
	Compiled bool
	// HasCanary: the release has a canary row.
	HasCanary bool
	// DatabaseInstalled: the release's database is installed (an epoch).
	DatabaseInstalled bool
	// NoDatabase: the matcher reported no database for the base.
	NoDatabase bool
	// MatchError: the matcher failed for another reason.
	MatchError bool
	// CanaryHit: the canary matched at least one advisory.
	CanaryHit bool
	// ProbeRan: the release's file held a record with a severity block to
	// sample (osvrecord.SeveritySample) and it was matched as a second
	// self-test; ProbeHit: the matcher returned that record. A file with
	// no such record runs only the canary.
	ProbeRan, ProbeHit bool
}

// osRules is the release outcome table, walked top-down.
var osRules = []struct {
	When    func(OSFacts) bool
	Outcome EcoOutcome
	Reason  string
}{
	{func(f OSFacts) bool { return !f.Compiled }, EcoNotScanned, ReasonNotCompiled},
	{func(f OSFacts) bool { return f.RPMOnWindows }, EcoNotScanned, ReasonRPMOnWindows},
	{func(f OSFacts) bool { return !f.HasCanary }, EcoNotScanned, ReasonNoOSCanary},
	{func(f OSFacts) bool { return !f.DatabaseInstalled || f.NoDatabase }, EcoNotScanned, ReasonNoDatabase},
	{func(f OSFacts) bool { return f.MatchError }, EcoNotScanned, ReasonMatchFailed},
	{func(f OSFacts) bool { return !f.CanaryHit }, EcoNotScanned, ReasonSelfTestFailed},
	{func(f OSFacts) bool { return f.ProbeRan && !f.ProbeHit }, EcoNotScanned, ReasonRecordsDropped},
	{func(OSFacts) bool { return true }, EcoScanned, ""},
}

// DecideOSRelease returns an image run's release outcome and reason.
func DecideOSRelease(f OSFacts) (EcoOutcome, string) {
	for _, r := range osRules {
		if r.When(f) {
			return r.Outcome, r.Reason
		}
	}
	return EcoNotScanned, ReasonMatchFailed
}

// osEcosystemOf returns the longest OS release label that prefixes an
// evidence string ("Red Hat:enterprise_linux:9 glib2@..."), "" for none.
func osEcosystemOf(evidence string) string {
	best := ""
	for eco := range osCanaries {
		if strings.HasPrefix(evidence, eco+" ") && len(eco) > len(best) {
			best = eco
		}
	}
	return best
}

// osFixHint is an OS package finding's fix hint, worded for both a host
// and a container image.
const osFixHint = "Upgrade the package with the distribution's package manager to a version the advisory lists as fixed. For a container image, rebuild it on an updated base image."

// SortedOSPackages returns the image's OS packages for the node-local
// inventory record: binary name, match name and version, sorted, kernel
// packages included (the record is the image's inventory, not the match).
func SortedOSPackages(pkgs []Package) []Package {
	out := make([]Package, 0, len(pkgs))
	for _, p := range pkgs {
		if IsOSPackage(p) {
			out = append(out, Package{Ecosystem: p.Ecosystem, Name: p.Name, Binary: p.Binary, Version: p.Version, Extractor: p.Extractor})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if binaryName(a) != binaryName(b) {
			return binaryName(a) < binaryName(b)
		}
		return a.Version < b.Version
	})
	return out
}
