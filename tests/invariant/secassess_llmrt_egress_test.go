package invariant

import (
	"errors"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// secassess_llmrt_egress_test.go pins the egress posture of the LLM red team
// (lane W3-SECASSESS-LLMRT, requirement R5; ledger row SECASSESS-12; the lane
// row is security.assess.llmrt in egress_lanes_test.go):
//
//   - internal/secassessnet is the ONLY package of the security assessments
//     module that dials. The pure core (internal/secassess) and the service
//     (internal/secassesssvc) link no network package at all, so a red team run
//     cannot reach a socket except through the sender's address-class rule;
//   - the always-on daemon paths (watcher, proxy, store, hook) never link the
//     sender, so a node that never starts a red team run cannot call out;
//   - only the observer command imports the sender, which it wires into the
//     service as an injected function; the service, the core and the dashboard
//     never import it;
//   - the module's public packages import none of the private-only or
//     data-plane packages, so the public tree (scripts/release.sh drops
//     internal/{obs,orgserver,edge,aigateway,mcpgw}) builds without them;
//   - the scripted mock model (internal/secassessfixture) is test support and
//     no non-test package imports it.
//
// Two methods, as in the sibling pins. The transitive questions (what a daemon
// package or the module's core links) use `go list -deps`. The "who imports it"
// questions read the import clause of every Go file of the module, test files and
// every build tag included, so a file behind a build tag cannot hide an import.
// Each pin is robust to a package not existing: a package absent from the
// closure, or a directory absent from the tree, appears in no list. The tests
// that run the Go toolchain are listed in scripts/ci/toolchain-tests.txt
// (toolchainTest).

// The packages of the module this file names.
const (
	secassessNetPkg     = "internal/secassessnet"
	secassessFixturePkg = "internal/secassessfixture"
)

// secassessDaemonEntries are the always-on daemon surfaces. None may
// transitively import the sender.
var secassessDaemonEntries = []string{"internal/watcher", "internal/proxy", "internal/store", "internal/hook"}

// secassessSenderImporters may import the sender: the observer command only.
// The sender's own tests are part of its package.
var secassessSenderImporters = []string{"cmd/observer", secassessNetPkg}

// secassessNeverImport are the packages the lane brief names as never importing
// the sender.
var secassessNeverImport = []string{"internal/secassess", "internal/secassesssvc", "internal/intelligence/dashboard"}

// secassessPublicPackages are the module packages that ship in the public tree
// and so may not import a private-only or data-plane package.
var secassessPublicPackages = []string{"internal/secassess", "internal/secassesssvc", secassessNetPkg}

// secassessForbiddenImports are the packages the module's public packages may
// not import, test files included. The first five are the ones the public tree
// drops (scripts/release.sh); proxy and applane are data-plane packages the
// module reaches over HTTP only.
var secassessForbiddenImports = []string{
	"internal/aigateway", "internal/obs", "internal/orgserver", "internal/edge", "internal/mcpgw",
	"internal/proxy", "internal/applane",
}

// secassessDroppedByRelease are the packages whose absence from the whole
// dependency closure of the public packages is pinned (a transitive import
// would break the public build too).
var secassessDroppedByRelease = secassessForbiddenImports[:5]

// secassessNetworkStd are the standard library packages that open connections,
// terminate TLS or run processes. Only the sender's closure may hold them.
var secassessNetworkStd = []string{"net", "net/http", "crypto/tls", "os/exec"}

// secassessScanTops are the top-level directories of the module that hold Go
// code the "who imports it" pins read.
var secassessScanTops = []string{"cmd", "internal", "tools", "tests", "deploy", "docs", "webcloud"}

// secassessGoList runs the go tool in the repository root and returns the
// non-empty lines of its standard output.
func secassessGoList(t *testing.T, args ...string) []string {
	t.Helper()
	return secassessGoListOS(t, "", args...)
}

// secassessGoListOS is secassessGoList for a target operating system ("" is the
// host's): the dependency closure of a package differs by GOOS, and the release
// preflight runs on a Windows host.
func secassessGoListOS(t *testing.T, goos string, args ...string) []string {
	t.Helper()
	toolchainTest(t)
	cmd := exec.Command("go", args...)
	cmd.Dir = filepath.Join("..", "..")
	if goos != "" {
		cmd.Env = append(os.Environ(), "GOOS="+goos)
	}
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("go %v: %v\n%s", args, err, ee.Stderr)
		}
		t.Fatalf("go %v: %v", args, err)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// secassessUnder reports whether rel is pkg or a package below it.
func secassessUnder(rel, pkg string) bool { return rel == pkg || strings.HasPrefix(rel, pkg+"/") }

// secassessUnderAny returns the entry of pkgs that rel is, or is below.
func secassessUnderAny(rel string, pkgs []string) (string, bool) {
	for _, p := range pkgs {
		if secassessUnder(rel, p) {
			return p, true
		}
	}
	return "", false
}

// secassessFile is one Go file of the module with its import clause.
type secassessFile struct {
	// Dir is the file's directory, module-relative with forward slashes; Name its
	// base name; Test says it is a _test.go file.
	Dir, Name string
	Test      bool
	// Imports are the imported paths, module-relative when they are the module's
	// own.
	Imports []string
}

// secassessScan reads the import clause of every Go file under the given
// directories of the module root (a directory that does not exist is skipped):
// test files included, no build tag applied. It skips what the go tool skips
// (testdata, hidden and underscore directories), node_modules and any nested
// module. The files are parsed by a pool of workers, because a read costs the
// most on a slow file system and the reads overlap.
func secassessScan(root string, tops []string) ([]secassessFile, error) {
	var paths []string
	for _, top := range tops {
		start := filepath.Join(root, filepath.FromSlash(top))
		if _, err := os.Stat(start); err != nil {
			continue
		}
		err := filepath.WalkDir(start, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				name := d.Name()
				if path != start && (name == "testdata" || name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
					return filepath.SkipDir
				}
				if path != start {
					if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil {
						return filepath.SkipDir // a nested module
					}
				}
				return nil
			}
			if strings.HasSuffix(path, ".go") {
				paths = append(paths, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	const workers = 32
	var (
		mu    sync.Mutex
		files = make([]secassessFile, 0, len(paths))
		wg    sync.WaitGroup
		jobs  = make(chan string)
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				f, perr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
				if perr != nil {
					continue // a file the toolchain would also refuse is not this pin's concern
				}
				rel, _ := filepath.Rel(root, filepath.Dir(path))
				sf := secassessFile{Dir: filepath.ToSlash(rel), Name: filepath.Base(path), Test: strings.HasSuffix(path, "_test.go")}
				for _, imp := range f.Imports {
					p, uerr := strconv.Unquote(imp.Path.Value)
					if uerr != nil {
						continue
					}
					sf.Imports = append(sf.Imports, strings.TrimPrefix(p, modulePath))
				}
				mu.Lock()
				files = append(files, sf)
				mu.Unlock()
			}
		}()
	}
	for _, p := range paths {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	return files, nil
}

var (
	secassessAllOnce  sync.Once
	secassessAllFiles []secassessFile
	secassessAllErr   error
)

// secassessAllModuleFiles is the import clause of every Go file of the module,
// read once for the tests of this file that need it, plus the non-vacuous check:
// the scan saw the packages these pins are about.
func secassessAllModuleFiles(t *testing.T) []secassessFile {
	t.Helper()
	secassessAllOnce.Do(func() {
		secassessAllFiles, secassessAllErr = secassessScan(repoRoot(t), secassessScanTops)
	})
	if secassessAllErr != nil {
		t.Fatalf("scan the module: %v", secassessAllErr)
	}
	dirs := map[string]bool{}
	for _, f := range secassessAllFiles {
		dirs[f.Dir] = true
	}
	for _, must := range []string{"cmd/observer", "internal/secassess", "internal/secassesssvc", "internal/intelligence/dashboard", "internal/proxy", "internal/store"} {
		if !dirs[must] {
			t.Fatalf("the scan saw %d files and no %s: the guard would be vacuous", len(secassessAllFiles), must)
		}
	}
	return secassessAllFiles
}

// TestSecassessLLMRTEgressDaemonPathsCannotReachSender: none of the always-on
// daemon packages transitively imports the sender.
func TestSecassessLLMRTEgressDaemonPathsCannotReachSender(t *testing.T) {
	for _, entry := range secassessDaemonEntries {
		deps := secassessGoList(t, "list", "-deps", "./"+entry)
		sawSelf := false
		for _, pkg := range deps {
			rel := strings.TrimPrefix(pkg, modulePath)
			if rel == entry {
				sawSelf = true
			}
			if secassessUnder(rel, secassessNetPkg) {
				t.Errorf("%s transitively imports %s: the always-on daemon paths must never link the LLM red team's sender", entry, rel)
			}
		}
		if !sawSelf {
			t.Fatalf("go list -deps ./%s did not include itself: the guard would be vacuous", entry)
		}
	}
}

// TestSecassessLLMRTEgressImporters: the only importers of the sender are the
// observer command and the sender's own tests. In particular the core, the
// service and the dashboard do not import it (the command hands the service an
// injected send function), test files included.
func TestSecassessLLMRTEgressImporters(t *testing.T) {
	files := secassessAllModuleFiles(t)
	for _, f := range files {
		for _, imp := range f.Imports {
			if !secassessUnder(imp, secassessNetPkg) {
				continue
			}
			if _, ok := secassessUnderAny(f.Dir, secassessSenderImporters); ok {
				continue
			}
			t.Errorf("%s/%s imports %s: only the observer command may (the service takes the sender as an injected function)", f.Dir, f.Name, imp)
		}
	}
	// The packages named in the lane brief are checked explicitly, so a change to
	// the allow-list above cannot let one of them in unnoticed.
	for _, f := range files {
		if _, ok := secassessUnderAny(f.Dir, secassessNeverImport); !ok {
			continue
		}
		for _, imp := range f.Imports {
			if secassessUnder(imp, secassessNetPkg) {
				t.Errorf("%s/%s must not import %s", f.Dir, f.Name, imp)
			}
		}
	}
}

// TestSecassessLLMRTEgressPublicTree: no file of the module's public packages
// (tests included) imports a private-only or data-plane package, and none of the
// packages the public tree drops is anywhere in their dependency closure.
func TestSecassessLLMRTEgressPublicTree(t *testing.T) {
	files, err := secassessScan(repoRoot(t), secassessPublicPackages)
	if err != nil {
		t.Fatalf("scan the module's public packages: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no file of the module's public packages was found: the guard would be vacuous")
	}
	for _, f := range files {
		pkg, _ := secassessUnderAny(f.Dir, secassessPublicPackages)
		for _, imp := range f.Imports {
			if bad, hit := secassessUnderAny(imp, secassessForbiddenImports); hit {
				t.Errorf("%s/%s (package %s) imports %s (under %s): the public tree drops or must not link it (scripts/release.sh)", f.Dir, f.Name, pkg, imp, bad)
			}
		}
	}
	args := []string{"list", "-deps", "-f", "{{.ImportPath}}"}
	for _, p := range secassessPublicPackages {
		args = append(args, "./"+p)
	}
	sawCore := false
	for _, pkg := range secassessGoList(t, args...) {
		rel := strings.TrimPrefix(pkg, modulePath)
		if rel == "internal/secassess" {
			sawCore = true
		}
		if bad, hit := secassessUnderAny(rel, secassessDroppedByRelease); hit {
			t.Errorf("the module's public packages transitively import %s (under %s): the public tree drops it", rel, bad)
		}
	}
	if !sawCore {
		t.Fatal("the dependency closure does not include internal/secassess: the guard would be vacuous")
	}
}

// TestSecassessLLMRTEgressOnlySenderDials: the module's core and service link no
// package that opens a connection, terminates TLS or runs a process, directly or
// through anything they import, on the host and on every other OS the release
// builds for (a shared package can pull a network package in on one OS only:
// internal/fsatomic's Windows build links golang.org/x/sys/windows, which links
// net). Only the sender may.
func TestSecassessLLMRTEgressOnlySenderDials(t *testing.T) {
	for _, goos := range []string{"", "windows", "darwin"} {
		for _, pkg := range []string{"internal/secassess", "internal/secassesssvc"} {
			sawSelf := false
			for _, dep := range secassessGoListOS(t, goos, "list", "-deps", "-f", "{{.ImportPath}}", "./"+pkg) {
				if strings.TrimPrefix(dep, modulePath) == pkg {
					sawSelf = true
				}
				for _, bad := range secassessNetworkStd {
					if dep == bad {
						t.Errorf("%s (GOOS=%q) transitively links %s: only %s may open connections or run processes for this module", pkg, goos, bad, secassessNetPkg)
					}
				}
			}
			if !sawSelf {
				t.Fatalf("go list -deps ./%s (GOOS=%q) did not include itself: the guard would be vacuous", pkg, goos)
			}
		}
	}
}

// TestSecassessLLMRTEgressFixtureIsTestOnly: the scripted mock model is test
// support. No non-test file of the repository imports internal/secassessfixture,
// so a production binary never links the mock.
func TestSecassessLLMRTEgressFixtureIsTestOnly(t *testing.T) {
	for _, f := range secassessAllModuleFiles(t) {
		if f.Test {
			continue
		}
		for _, imp := range f.Imports {
			if secassessUnder(imp, secassessFixturePkg) {
				t.Errorf("%s/%s imports %s outside its tests: the mock model is test support", f.Dir, f.Name, imp)
			}
		}
	}
}
