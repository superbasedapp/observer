package sourcescan

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// RecordDir is the module-relative directory of the committed scan records
// (files of cmd/observer's own package, see the package comment).
const RecordDir = "cmd/observer/testdata/sourcescan"

// The record file names under RecordDir.
const (
	BareUSDRecord  = "bare-usd-sites.tsv"
	HomeVarsRecord = "home-vars.tsv"
	KeystoreRecord = "keystore-services.tsv"
)

// BareUSDAdminPlanes are excluded from the dollar-site scan wholesale:
// admin-facing planes, where admins always see dollars (operator ruling
// 2026-10-02).
var BareUSDAdminPlanes = []string{
	"internal/orgserver/", "internal/cloudserver/", "internal/mcpgw/", "internal/obs/", "internal/evalcore/",
}

// BareUSDSite matches a line that formats a dollar figure ("$%.2f",
// "$" + amount).
var BareUSDSite = regexp.MustCompile(`\$%[-+ #0-9.]*[fdgsv]|\$"\s*\+`)

// BareUSDMarker is the comment an allow-listed dollar site carries.
const BareUSDMarker = "no-bare-usd:allow"

// BareUSDSites scans the node binary's code under root (cmd/observer's own
// files and internal/, minus BareUSDAdminPlanes; no test file) and returns
// one row per file that formats a dollar figure: the module-relative path
// and "marker" when the file carries BareUSDMarker, else "nomarker". Sorted
// by path.
func BareUSDSites(root string) ([][]string, error) {
	var rows [][]string
	for _, dir := range []string{"cmd/observer", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel := relSlash(root, p)
			if d.IsDir() {
				for _, plane := range BareUSDAdminPlanes {
					if rel+"/" == plane {
						return filepath.SkipDir
					}
				}
				return nil
			}
			if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			if dir == "cmd/observer" && strings.Contains(strings.TrimPrefix(rel, "cmd/observer/"), "/") {
				return nil
			}
			src, err := os.ReadFile(p) //nolint:gosec // G304: the repository's own sources
			if err != nil {
				return err
			}
			if !hasDollarSite(src) {
				return nil
			}
			mark := "nomarker"
			if bytes.Contains(src, []byte(BareUSDMarker)) {
				mark = "marker"
			}
			rows = append(rows, []string{rel, mark})
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("sourcescan.BareUSDSites: walk %s: %w", dir, err)
		}
	}
	sortRows(rows)
	return rows, nil
}

// hasDollarSite reports whether a non-comment line of src matches
// BareUSDSite.
func hasDollarSite(src []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(src))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "//") {
			continue
		}
		if BareUSDSite.MatchString(line) {
			return true
		}
	}
	return false
}

// HomeScanDirs are the source trees (module-relative) whose code resolves a
// per-user config location: the hook, MCP and proxy-route writers, the
// detectors and adapters that find installed tools, the agentconfig
// catalogue and cmd/observer.
var HomeScanDirs = []string{
	"cmd/observer",
	"internal/adapter",
	"internal/agentconfig",
	"internal/hook",
	"internal/integration",
	"internal/mcp",
	"internal/mcpregister",
	"internal/proxyroute",
	"internal/shellwrapsvc",
	"internal/toolresolve",
}

// HomeVarLiteral matches a Go string literal that is exactly a home-shaped
// environment variable name (..._HOME, ..._DIR, ..._CONFIG, ..._CONFIG_DIR,
// ..._DATA_DIR, ..._SETTINGS_PATH) or a Windows profile root.
var HomeVarLiteral = regexp.MustCompile(`"([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:HOME|DIR|CONFIG|SETTINGS_PATH)|APPDATA|LOCALAPPDATA|USERPROFILE)"`)

// HomeVars scans HomeScanDirs under root (no test file, no testdata or
// node_modules directory) for home-shaped variable names and returns one
// row per name: the name and the first file (module-relative, in walk
// order) that names it. Sorted by name.
func HomeVars(root string) ([][]string, error) {
	found := map[string]string{}
	for _, dir := range HomeScanDirs {
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(p) //nolint:gosec // G304: the repository's own sources
			if err != nil {
				return err
			}
			for _, m := range HomeVarLiteral.FindAllStringSubmatch(string(src), -1) {
				if _, ok := found[m[1]]; !ok {
					found[m[1]] = relSlash(root, p)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("sourcescan.HomeVars: scan %s: %w", dir, err)
		}
	}
	return mapRows(found), nil
}

// keystoreServiceMark is a literal every match of keystoreService holds
// once its line is lower-cased. The regexp is case-insensitive, and while
// its "s" (and the "k" of KeychainID) also fold to non-ASCII letters
// (U+017F, U+212A), "b", "o" and "-" fold only to their own ASCII cases,
// which bytes.ToLower maps back: a line without the mark cannot match.
var keystoreServiceMark = []byte(`bo-`)

// keystoreService matches a declared keychain service name.
var keystoreService = regexp.MustCompile(`(?i)(KeystoreService|ServiceName|KeychainID)\b[^"\n]*"(sbo-[a-z0-9-]+-v[0-9]+)"`)

// KeystoreServices scans cmd/ and internal/ under root (no test file, no
// path holding "orgserver", nothing under cmd/observer-cloud: the server
// binaries' own keychain entries, such as the observer-cloud staff CLI's
// session, are not the observer binary's to list or uninstall) for declared
// keychain service names and returns
// one row per service: the name and the last file (module-relative, in
// walk order) that declares it. Sorted by name.
func KeystoreServices(root string) ([][]string, error) {
	seen := map[string]string{}
	for _, dir := range []string{"cmd", "internal"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "orgserver") ||
				strings.Contains(filepath.ToSlash(p), "cmd/observer-cloud/") {
				return nil
			}
			b, rerr := os.ReadFile(p) //nolint:gosec // G304: the repository's own sources
			if rerr != nil {
				return nil
			}
			// A match never crosses a line ([^"\n]* and the literals hold
			// no newline) and always holds keystoreServiceMark once
			// lower-cased, so the regexp runs only on the lines that do:
			// the same matches as running it on the whole file, without
			// scanning every line of the tree with a case-insensitive
			// alternation (100 s under -race).
			if !bytes.Contains(bytes.ToLower(b), keystoreServiceMark) {
				return nil
			}
			for _, line := range bytes.Split(b, []byte("\n")) {
				if !bytes.Contains(bytes.ToLower(line), keystoreServiceMark) {
					continue
				}
				for _, m := range keystoreService.FindAllSubmatch(line, -1) {
					seen[string(m[2])] = relSlash(root, p)
				}
			}
			return nil
		})
	}
	return mapRows(seen), nil
}

// FormatRecord renders rows as a scan record: a header comment, then one
// tab separated line per row.
func FormatRecord(name string, rows [][]string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s: a source scan record (tests/sourcescan). Generated; refresh it with\n", name)
	b.WriteString("#   go test ./tests/sourcescan -run TestScanRecordsAreCurrent -update\n")
	for _, r := range rows {
		b.WriteString(strings.Join(r, "\t"))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// ParseRecord reads a scan record back into rows (comment and blank lines
// skipped).
func ParseRecord(b []byte) [][]string {
	var rows [][]string
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		rows = append(rows, strings.Split(l, "\t"))
	}
	return rows
}

func relSlash(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(rel)
}

func sortRows(rows [][]string) {
	sort.Slice(rows, func(i, j int) bool { return rows[i][0] < rows[j][0] })
}

func mapRows(m map[string]string) [][]string {
	rows := make([][]string, 0, len(m))
	for k, v := range m {
		rows = append(rows, []string{k, v})
	}
	sortRows(rows)
	return rows
}
