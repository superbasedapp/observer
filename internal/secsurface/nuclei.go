package secsurface

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// Tick is one of the two nuclei runs a person can tick.
type Tick string

// The ticks.
const (
	// TickExposure: exposed files, admin panels and version checks.
	TickExposure Tick = "exposure"
	// TickAttack: templates that send a working attack (known CVEs and
	// vulnerabilities, misconfigurations).
	TickAttack Tick = "attack"
)

// Valid reports whether t is a known tick.
func (t Tick) Valid() bool { _, ok := tickDirs[t]; return ok }

// Driver is the engine name a tick's findings record under.
func (t Tick) Driver() string { return "surface-nuclei-" + string(t) }

// tickDirs are the template directories each tick runs. v1 leaves the CVE
// set out of the first tick.
var tickDirs = map[Tick][]string{
	TickExposure: {"http/exposures", "http/exposed-panels", "http/technologies"},
	TickAttack:   {"http/cves", "http/vulnerabilities", "http/misconfiguration"},
}

// ExcludedTags are always excluded, in both ticks: intrusive,
// denial-of-service, brute-force and fuzzing templates, login testing,
// out-of-band templates, takeover checks and lookups on other sites.
var ExcludedTags = []string{"intrusive", "dos", "bruteforce", "brute-force", "fuzz", "fuzzing", "default-login", "oast", "takeover", "osint", "headless", "code"}

// The pinned template release. Its archive is checked by a digest of the
// template files it holds (TreeDigest over the tick directories), since an
// archive's own bytes are not stable.
const (
	TemplatesVersion = "v10.5.4"
	TemplatesCommit  = "e7a2f7f0267cc447568b0463bf398a85685e6793"
	// TemplatesTreeDigest is TreeDigest over every .yaml file under the
	// tick directories at TemplatesCommit.
	TemplatesTreeDigest = "351ad9453b37aaadd7267e02d47d3459db33145f52ddcae90c86ed1577c42764"
	// TemplatesCount is how many template files the digest covers.
	TemplatesCount = 10280
	// TemplatesArchiveURL is the release's source archive.
	TemplatesArchiveURL = "https://github.com/projectdiscovery/nuclei-templates/archive/" + TemplatesCommit + ".tar.gz"
	// TemplatesMaxArchive caps the archive download.
	TemplatesMaxArchive = 256 << 20
	// TemplatesLicense is kept beside the templates (MIT).
	TemplatesLicense = "LICENSE.md"
)

// TemplateWanted reports whether an archive path (slash-separated, relative
// to the release root) is a template one of the ticks runs.
func TemplateWanted(rel string) bool {
	if !strings.HasSuffix(rel, ".yaml") || strings.Contains(rel, "..") {
		return false
	}
	for _, dirs := range tickDirs {
		for _, d := range dirs {
			if strings.HasPrefix(rel, d+"/") {
				return true
			}
		}
	}
	return false
}

// TreeFile is one template file: its slash path and its sha256.
type TreeFile struct {
	Path   string
	SHA256 string
}

// TreeDigest is the sha256 over the sorted "sha256  path" lines of files.
func TreeDigest(files []TreeFile) string {
	lines := make([]string, 0, len(files))
	for _, f := range files {
		lines = append(lines, f.SHA256+"  "+f.Path+"\n")
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// NucleiArgs are the arguments of one tick against one target URL. Every
// request goes through proxyURL, the lane's own loopback proxy, which lets
// through only the ticked host's checked address and counts each request
// against the host's budget. No out-of-band server, no update check, no
// redirect, one template and one host at a time.
func NucleiArgs(t Tick, templatesDir, target, proxyURL string, l Limits) []string {
	dirs := make([]string, 0, len(tickDirs[t]))
	for _, d := range tickDirs[t] {
		dirs = append(dirs, filepath.Join(templatesDir, filepath.FromSlash(d)))
	}
	rate := int(l.RatePerSecond)
	if rate < 1 {
		rate = 1
	}
	return []string{
		"-u", target,
		"-t", strings.Join(dirs, ","),
		"-pt", "http",
		"-etags", strings.Join(ExcludedTags, ","),
		"-ni", "-duc", "-dr",
		"-p", proxyURL,
		"-rl", strconv.Itoa(rate), "-c", "1", "-bs", "1", "-pc", "1",
		"-timeout", "5", "-retries", "0",
		"-H", "User-Agent: " + UserAgent,
		"-jsonl", "-or", "-ot", "-nc", "-silent",
		"-stats", "-sj", "-si", "1",
	}
}

// NucleiHit is one nuclei result line, reduced to facts: no request,
// response or extracted value is kept.
type NucleiHit struct {
	Template string
	Name     string
	Severity policy.FindingSeverity
	Ref      string
	Path     string
	Matcher  string
	// Extracted is how many values the template extracted (never the
	// values themselves).
	Extracted int
}

type nucleiLine struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name      string   `json:"name"`
		Severity  string   `json:"severity"`
		Reference []string `json:"reference"`
	} `json:"info"`
	MatchedAt string   `json:"matched-at"`
	Matcher   string   `json:"matcher-name"`
	Extracted []string `json:"extracted-results"`
}

var nucleiSeverity = map[string]policy.FindingSeverity{
	"info": policy.FindingSeverityInfo, "low": policy.FindingSeverityLow, "medium": policy.FindingSeverityMedium,
	"high": policy.FindingSeverityHigh, "critical": policy.FindingSeverityCritical,
}

// ParseNucleiLine reads one -jsonl output line.
func ParseNucleiLine(b []byte) (NucleiHit, bool) {
	var l nucleiLine
	if json.Unmarshal(b, &l) != nil || l.TemplateID == "" {
		return NucleiHit{}, false
	}
	h := NucleiHit{Template: clipText(l.TemplateID, 128), Name: clipText(l.Info.Name, 160), Matcher: clipText(l.Matcher, 64), Extracted: len(l.Extracted)}
	h.Severity = nucleiSeverity[strings.ToLower(l.Info.Severity)]
	if h.Severity == "" {
		h.Severity = policy.FindingSeverityInfo
	}
	if len(l.Info.Reference) > 0 {
		h.Ref = clipText(l.Info.Reference[0], 200)
	}
	if u, err := url.Parse(l.MatchedAt); err == nil && u.Path != "" {
		h.Path = clipText(u.EscapedPath(), 200)
	} else {
		h.Path = "/"
	}
	return h, true
}

// ParseNucleiStats reads the request count from one -sj stats line.
func ParseNucleiStats(b []byte) (int, bool) {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return 0, false
	}
	switch v := m["requests"].(type) {
	case string:
		n, err := strconv.Atoi(v)
		return n, err == nil
	case float64:
		return int(v), true
	}
	return 0, false
}

// HitFromNuclei is the host hit a nuclei result makes.
func HitFromNuclei(t Tick, host string, port int, h NucleiHit) Hit {
	ev := "template " + h.Template
	if h.Matcher != "" {
		ev += ", matcher " + h.Matcher
	}
	if h.Extracted > 0 {
		ev += ", " + strconv.Itoa(h.Extracted) + " value(s) extracted (not kept)"
	}
	return Hit{
		Check: "nuclei:" + h.Template, Host: host, Port: port, Path: h.Path, Key: h.Matcher, Evidence: ev,
		Driver: t.Driver(), Severity: h.Severity, Title: h.Name, Ref: h.Ref,
	}
}

func clipText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n]
	}
	return s
}
