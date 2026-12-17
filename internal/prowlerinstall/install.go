// Package prowlerinstall is the plan of Observer's own Prowler install (the
// Cloud card's Install Prowler, `observer security cloud install-prowler`;
// security gap closure, the "no dead ends" lane): the tested Prowler in its
// own virtual environment under Observer's folder, with every Python
// package pinned by version and sha256 in the lock compiled into this
// package, so a person with Python and no pip or pipx can still run the
// cloud check from the dashboard.
//
// The plan, top to bottom:
//
//  1. Python: this machine's python3 when it is a version the tested
//     Prowler supports (3.10 to 3.13); otherwise a pinned standalone CPython
//     (python-build-standalone) whose archive is checked against its sha256
//     here and unpacked into the install folder.
//  2. A virtual environment created without pip (python -m venv
//     --without-pip), so no pip of the machine is used or needed.
//  3. pip from its pinned wheel, run from the wheel file itself.
//  4. pip installs the bootstrap lock (setuptools and wheel, binary only),
//     then the Prowler lock with --require-hashes, --no-deps and
//     --no-build-isolation: every file pip downloads must match a hash in
//     the lock, and nothing outside the lock is installed.
//  5. prowler --version must print the tested version before the install
//     is recorded.
//
// No I/O but the archive extractor (Extract, which writes only under the
// folder it is given): the caller downloads (internal/prowlerget), runs the
// processes and keeps the record.
package prowlerinstall

import (
	_ "embed"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Version is the Prowler the lock installs: seccloud.TestedVersion.
const Version = "5.55.0"

// Lock is the hash-locked requirements of Prowler Version, generated with
// `uv pip compile --universal --python-version 3.10 --generate-hashes` over
// prowler==5.55.0 plus setuptools and wheel (twelve of its packages publish
// only source archives, built with the locked setuptools).
//
//go:embed prowler-5.55.0.lock
var Lock []byte

// BootstrapLock is the setuptools and wheel entries of Lock, installed
// first and as wheels only, so the source-only packages build without
// fetching an unpinned build backend.
//
//go:embed bootstrap.lock
var BootstrapLock []byte

// LockName and BootstrapName are the file names the locks are written as.
const (
	LockName      = "prowler-" + Version + ".lock"
	BootstrapName = "bootstrap.lock"
)

// Index is the one package index pip reads.
const Index = "https://pypi.org/simple"

// File is one pinned download.
type File struct {
	URL    string
	SHA256 string
	// Max caps the download.
	Max int64
	// Name is the file name it is saved as.
	Name string
}

// PipWheel is pip, run from its wheel (pip 26.3.1 needs Python 3.10 or
// later, as Prowler does).
var PipWheel = File{
	URL:    "https://files.pythonhosted.org/packages/81/58/267b69da183283de67d6f1567dca30b7725f556a5a96451a096e426097e4/pip-26.3.1-py3-none-any.whl",
	SHA256: "5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb",
	Max:    1951159,
	Name:   "pip-26.3.1-py3-none-any.whl",
}

// PythonVersion is the standalone CPython the install falls back to.
const PythonVersion = "3.12.16"

// pythonRelease is its python-build-standalone release.
const pythonRelease = "20261211"

// maxPython caps the standalone archive (install_only_stripped is about 30
// MB on every platform; the sha256 is what is checked).
const maxPython = 96 << 20

// standalone are the pinned archives by GOOS/GOARCH (sha256 from the
// release's own metadata, as astral-sh/uv records it).
var standalone = map[string]struct{ triple, sha string }{
	"linux/amd64":   {"x86_64-unknown-linux-gnu", "cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"},
	"linux/arm64":   {"aarch64-unknown-linux-gnu", "f6ef16a71467610f47734e0621aaf4e7d3ea14e8000ca62999e43a02e25065a0"},
	"darwin/amd64":  {"x86_64-apple-darwin", "d09ad35535460dab4e0138ff7773c6d28694efa012898b5ae82d278e9d6f157d"},
	"darwin/arm64":  {"aarch64-apple-darwin", "3bd0bed8be496ce15ab7cd4e6d0426a43d72c238c3e101a618f078b8204ce937"},
	"windows/amd64": {"x86_64-pc-windows-msvc", "7e10570ab4d0c7b21560f86ddf8b2214f4192a9ec4428c57b8250adab68755cd"},
}

// Standalone is the pinned standalone CPython archive for goos/goarch, or
// false when none is pinned for that platform.
func Standalone(goos, goarch string) (File, bool) {
	p, ok := standalone[goos+"/"+goarch]
	if !ok {
		return File{}, false
	}
	name := "cpython-" + PythonVersion + "+" + pythonRelease + "-" + p.triple + "-install_only_stripped.tar.gz"
	return File{
		URL:    "https://github.com/astral-sh/python-build-standalone/releases/download/" + pythonRelease + "/" + strings.ReplaceAll(name, "+", "%2B"),
		SHA256: p.sha, Max: maxPython, Name: name,
	}, true
}

// The Python versions the tested Prowler supports: 3.10 up to, not
// including, 3.14 (its requires-python).
const (
	minMinor = 10
	maxMinor = 13
)

var pyVersion = regexp.MustCompile(`Python (\d+)\.(\d+)(?:\.(\d+))?`)

// ParsePython reads `python3 --version` output ("Python 3.13.2").
func ParsePython(out string) (major, minor int, full string, ok bool) {
	m := pyVersion.FindStringSubmatch(out)
	if m == nil {
		return 0, 0, "", false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	full = m[1] + "." + m[2]
	if m[3] != "" {
		full += "." + m[3]
	}
	return major, minor, full, true
}

// Supported reports whether a Python version can run the tested Prowler.
func Supported(major, minor int) bool {
	return major == 3 && minor >= minMinor && minor <= maxMinor
}

// Layout is the install's folder: <base>/<Version>.
type Layout struct {
	Dir string
	// Python is the standalone CPython's folder (unused with the machine's
	// own Python).
	Python string
	// Venv is the virtual environment.
	Venv string
	// Downloads holds the pinned files and the locks while installing.
	Downloads string
	// Record is the install record, written last.
	Record string
	// Log is the install's output.
	Log string
}

// LayoutAt is the layout under base (Observer's scanners folder for
// Prowler).
func LayoutAt(base string) Layout {
	dir := filepath.Join(base, Version)
	return Layout{
		Dir: dir, Python: filepath.Join(dir, "python"), Venv: filepath.Join(dir, "venv"),
		Downloads: filepath.Join(dir, "downloads"), Record: filepath.Join(dir, "install.json"),
		Log: filepath.Join(dir, "install.log"),
	}
}

// StandalonePython is the standalone archive's interpreter under l.Python.
func (l Layout) StandalonePython(goos string) string {
	if goos == "windows" {
		return filepath.Join(l.Python, "python", "python.exe")
	}
	return filepath.Join(l.Python, "python", "bin", "python3")
}

// VenvPython is the virtual environment's interpreter.
func (l Layout) VenvPython(goos string) string {
	if goos == "windows" {
		return filepath.Join(l.Venv, "Scripts", "python.exe")
	}
	return filepath.Join(l.Venv, "bin", "python")
}

// Prowler is the installed prowler program.
func (l Layout) Prowler(goos string) string {
	if goos == "windows" {
		return filepath.Join(l.Venv, "Scripts", "prowler.exe")
	}
	return filepath.Join(l.Venv, "bin", "prowler")
}

// pipBase are the options every pip run takes: no config file, no prompt,
// no self-update check, nothing outside the lock, the one index.
var pipBase = []string{"install", "--isolated", "--no-input", "--disable-pip-version-check", "--no-cache-dir", "--require-hashes", "--no-deps", "--index-url", Index}

// PipArgs is the argv after the venv's python for one pip pass: the
// bootstrap pass (binary only) or the Prowler pass (no build isolation, so
// a source package builds with the locked setuptools).
func (l Layout) PipArgs(bootstrap bool) []string {
	args := append([]string{filepath.Join(l.Downloads, PipWheel.Name, "pip")}, pipBase...)
	if bootstrap {
		return append(args, "--only-binary", ":all:", "-r", filepath.Join(l.Downloads, BootstrapName))
	}
	return append(args, "--no-build-isolation", "-r", filepath.Join(l.Downloads, LockName))
}

// Record is the install record.
type Record struct {
	Version string `json:"version"`
	// Python is the interpreter the venv was made from, in words.
	Python string `json:"python"`
	// LockSHA256 is the sha256 of the lock installed.
	LockSHA256  string `json:"lock_sha256"`
	InstalledAt string `json:"installed_at"`
}

// Choice is which Python the install uses.
type Choice struct {
	// System: the machine's own python3 (at SystemPath).
	System     bool
	SystemPath string
	// Words names it for the person.
	Words string
	// Standalone is the archive to download when not System.
	Standalone File
	// Unavailable: no usable Python and none pinned for this platform.
	Unavailable string
}

// Choose picks the Python: the machine's python3 when found and supported,
// else the pinned standalone CPython.
func Choose(systemPath, versionOut, goos, goarch string) Choice {
	if systemPath != "" {
		if major, minor, full, ok := ParsePython(versionOut); ok && Supported(major, minor) {
			return Choice{System: true, SystemPath: systemPath, Words: "Python " + full + " on this machine"}
		}
	}
	f, ok := Standalone(goos, goarch)
	if !ok {
		return Choice{Unavailable: fmt.Sprintf("no Python that runs Prowler %s is on this machine, and Observer pins no standalone Python for %s/%s", Version, goos, goarch)}
	}
	why := "no python3 is on this machine"
	if _, _, full, ok := ParsePython(versionOut); ok && systemPath != "" {
		why = "Python " + full + " on this machine is not one Prowler " + Version + " supports: 3.10 to 3.13"
	}
	return Choice{Standalone: f, Words: "a standalone Python " + PythonVersion + " (" + why + ")"}
}

// DiskWords is the install's size on disk, measured on Linux with Python
// 3.13 (1.4 GB for the virtual environment).
const DiskWords = "about 1.5 GB"

// AcceptText is the sentence the person accepts before anything is
// downloaded.
func AcceptText(c Choice, dir string) string {
	if c.Unavailable != "" {
		return c.Unavailable + "."
	}
	py := "It uses " + c.Words + "."
	if !c.System {
		py = "It downloads " + c.Words + " and checks the archive against its pinned sha256 (" + c.Standalone.URL + ")."
	}
	return "Observer installs Prowler " + Version + " into its own folder (" + dir + "), separate from anything else on this machine. " + py +
		" pip " + strings.TrimSuffix(strings.TrimPrefix(PipWheel.Name, "pip-"), "-py3-none-any.whl") + " comes from PyPI (files.pythonhosted.org), checked against its pinned sha256, and installs the " +
		strconv.Itoa(Packages()) + " packages Prowler needs from PyPI, each one checked against the sha256 in Observer's lock. It takes " + DiskWords +
		" and a few minutes. Nothing about your accounts is sent; your cloud sign-in stays your own."
}

// Packages is how many packages the lock pins.
func Packages() int {
	n := 0
	for _, line := range strings.Split(string(Lock), "\n") {
		if line != "" && line[0] != ' ' && line[0] != '#' && strings.Contains(line, "==") {
			n++
		}
	}
	return n
}
