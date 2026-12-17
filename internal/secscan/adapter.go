package secscan

import (
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secfinding/sarif"
)

// SeveritySource names where an adapter reads a result's severity
// (revision 2.4 [JSP-12]: each template names its severity source
// explicitly).
type SeveritySource string

// The SeveritySource values.
const (
	// SeverityFromLevel reads the result's SARIF level, else its rule's
	// default level.
	SeverityFromLevel SeveritySource = "level"
	// SeverityFromRuleLevel reads only the rule's default level (Opengrep
	// puts severity on the rule, not the result [JSP-8]).
	SeverityFromRuleLevel SeveritySource = "rule_level"
	// SeverityFromSecuritySeverity reads the rule's numeric
	// security-severity property (GitHub's convention).
	SeverityFromSecuritySeverity SeveritySource = "security_severity"
	// SeverityFromResultProperty reads a named result property.
	SeverityFromResultProperty SeveritySource = "result_property"
	// SeverityFixed uses the row's fixed severity.
	SeverityFixed SeveritySource = "fixed"
)

// AdapterRow is one driver's semantic adapter as data (section 4.5.3):
// how the engine's levels and properties map onto the finding model. The
// pure function Adapt walks it.
type AdapterRow struct {
	Name string
	// Category is the category every result of the engine carries.
	Category secfinding.Category
	// SeverityFrom, SeverityProperty and LevelMap map the engine's levels
	// (lowercased) onto a severity; an unmapped level reads as Default.
	SeverityFrom     SeveritySource
	SeverityProperty string
	LevelMap         map[string]secfinding.Severity
	Default          secfinding.Severity
	// Confidence is the confidence the engine's results carry.
	Confidence secfinding.Confidence
	// Fingerprint is the result fingerprint key that is location-free
	// (Opengrep's matchBasedId/v1); "" when the engine has none.
	Fingerprint string
	// MaxResults caps the results kept per run; 0 means sarif.MaxResults.
	MaxResults int
	// RuleText: a finding's message is its rule's static title from the
	// run's tool.driver.rules[] entry (RuleTitle), never the per-result
	// message. Only for an engine Observer runs with its own bundled checks,
	// never one whose rules a repository or a person can supply.
	RuleText bool
	// HelpHosts are the hosts a rule's helpUri may name to be kept as the
	// finding's help link (HelpLink); none keeps no link, AnyHelpHost any
	// https host.
	HelpHosts []string
}

// sarifLevels is the common SARIF level mapping.
var sarifLevels = map[string]secfinding.Severity{
	"error": policy.FindingSeverityHigh, "warning": policy.FindingSeverityMedium,
	"note": policy.FindingSeverityLow, "none": policy.FindingSeverityInfo,
}

// adapterTable is the semantic adapter table, one row per planned engine
// (section 4.4) plus the generic import and the strictest custom default.
var adapterTable = map[string]AdapterRow{
	"opengrep": {
		Name: "opengrep", Category: policy.FindingCodeVuln, SeverityFrom: SeverityFromRuleLevel,
		LevelMap: sarifLevels, Default: policy.FindingSeverityMedium, Confidence: policy.FindingConfidenceMedium,
		Fingerprint: "matchBasedId/v1",
	},
	"osv": {
		Name: "osv", Category: policy.FindingVulnerableDependency, SeverityFrom: SeverityFromSecuritySeverity,
		LevelMap: sarifLevels, Default: policy.FindingSeverityMedium, Confidence: policy.FindingConfidenceHigh,
	},
	"gitleaks": {
		Name: "gitleaks", Category: policy.FindingSecret, SeverityFrom: SeverityFixed,
		Default: policy.FindingSeverityHigh, Confidence: policy.FindingConfidenceMedium,
	},
	"trivy": {
		Name: "trivy", Category: policy.FindingVulnerableDependency, SeverityFrom: SeverityFromSecuritySeverity,
		LevelMap: sarifLevels, Default: policy.FindingSeverityMedium, Confidence: policy.FindingConfidenceHigh,
	},
	// trivy-config is `trivy config` (misconfiguration only, lane
	// GATES-SEC): every result is an iac finding, its severity from the
	// rule's security-severity, else the result level (seciac.SeverityTable).
	"trivy-config": {
		Name: "trivy-config", Category: policy.FindingIaC, SeverityFrom: SeverityFromSecuritySeverity,
		LevelMap: sarifLevels, Default: policy.FindingSeverityMedium, Confidence: policy.FindingConfidenceMedium,
		RuleText: true, HelpHosts: []string{"avd.aquasec.com"},
	},
	"kics": {
		Name: "kics", Category: policy.FindingIaC, SeverityFrom: SeverityFromLevel,
		LevelMap: sarifLevels, Default: policy.FindingSeverityMedium, Confidence: policy.FindingConfidenceMedium,
		// KICS's help links are its pinned queries' descriptionUrl, on many
		// vendors' documentation sites (all https at v2.2.0).
		RuleText: true, HelpHosts: []string{AnyHelpHost},
	},
	"actionlint": {
		Name: "actionlint", Category: policy.FindingCIConfig, SeverityFrom: SeverityFixed,
		Default: policy.FindingSeverityLow, Confidence: policy.FindingConfidenceMedium,
	},
	// sarif-import takes the strictest default too (lane sec-g5, section
	// 4.5.3 "In"): the producing tool is the developer's, run outside
	// Observer, so its levels never map above medium and every result is
	// low confidence (flag only).
	"sarif-import": {
		Name: "sarif-import", Category: policy.FindingCodeVuln, SeverityFrom: SeverityFromLevel,
		LevelMap: map[string]secfinding.Severity{
			"error": policy.FindingSeverityMedium, "warning": policy.FindingSeverityLow,
			"note": policy.FindingSeverityInfo, "none": policy.FindingSeverityInfo,
		},
		Default: policy.FindingSeverityInfo, Confidence: policy.FindingConfidenceLow, MaxResults: 1000,
	},
	// custom is the strictest default (section 8.6): every result is low
	// confidence, capped hard, its levels mapped but never above medium.
	"custom": {
		Name: "custom", Category: policy.FindingCodeVuln, SeverityFrom: SeverityFromLevel,
		LevelMap: map[string]secfinding.Severity{
			"error": policy.FindingSeverityMedium, "warning": policy.FindingSeverityLow,
			"note": policy.FindingSeverityInfo, "none": policy.FindingSeverityInfo,
		},
		Default: policy.FindingSeverityInfo, Confidence: policy.FindingConfidenceLow, MaxResults: 1000,
	},
}

// Adapter returns the named semantic adapter row.
func Adapter(name string) (AdapterRow, bool) {
	r, ok := adapterTable[name]
	return r, ok
}

// AdapterNames returns every adapter name.
func AdapterNames() []string {
	out := make([]string, 0, len(adapterTable))
	for n := range adapterTable {
		out = append(out, n)
	}
	return out
}

// AdaptOptions are the per-run inputs of Adapt.
type AdaptOptions struct {
	ProjectRoot     string
	ProjectRootHash string
	Scope           secfinding.Scope
	Engine          EngineIdentity
	// RulePrefix is the stable rules directory, in the dotted form the
	// engine embeds in its rule ids (Opengrep [JSP-8]); it is stripped.
	RulePrefix string
	// SelfTestPassed: the driver's self-test passed for its current
	// digests and versions. Without it, zero results is unknown, never
	// clean (revision 2.4 [JSP-12]).
	SelfTestPassed bool
	// UnknownMarker: an unknown-marking stderr pattern appeared.
	UnknownMarker bool
	// KeepAll lifts the row's result cap (AdapterRow.MaxResults and
	// sarif.MaxResults): every result of the run is mapped. The run's own
	// document is still bounded by sarif.MaxBytes. Set only for a document the
	// caller wrote itself or an engine it ran itself (the box assessment); the
	// zero value keeps every cap.
	KeepAll bool
	// NoRuleText keeps the generic message on a row that would read its
	// rule's text: the run read a configuration the repository may carry
	// (the org or the developer allowed it), so its rules may be the
	// repository's own words.
	NoRuleText bool
	// ResultMessage reads each result's own message text as the finding's title
	// (cleaned, one line, capped, never a link). Set only for a document
	// Observer derived itself from a model it checked (the assessments' import),
	// whose messages are built from closed tables; the message of any other
	// file is the producing tool's text and is never read.
	ResultMessage bool
}

// MaxRuleTitle caps a rule title in characters.
const MaxRuleTitle = 160

// maxHelpURL caps a help link in bytes.
const maxHelpURL = 400

// RuleTitle is a one-line title from an engine rule's static text: its
// shortDescription, else its name, with control characters turned into
// spaces, whitespace collapsed and the length capped. Text carrying a URL is
// refused (a title is never a link). "" when the rule has no usable text.
func RuleTitle(r sarif.Rule) string {
	for _, s := range []string{r.ShortDescription, r.Name} {
		if t := cleanTitle(s); t != "" && t != r.ID {
			return t
		}
	}
	return ""
}

func cleanTitle(s string) string {
	if len(s) > 8*MaxRuleTitle {
		s = s[:8*MaxRuleTitle]
	}
	s = strings.Map(func(r rune) rune {
		if r == '\uFFFD' || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if strings.Contains(s, "://") {
		return ""
	}
	if r := []rune(s); len(r) > MaxRuleTitle {
		s = strings.TrimSpace(string(r[:MaxRuleTitle-3])) + "..."
	}
	return s
}

// AnyHelpHost in AdapterRow.HelpHosts lets a help link name any host.
const AnyHelpHost = "*"

// HelpLink returns raw when it is an https link to one of hosts (or any
// host when hosts holds AnyHelpHost), with no
// user, port, quote, space or backslash, at most maxHelpURL bytes; "" otherwise.
func HelpLink(raw string, hosts []string) string {
	if raw == "" || len(raw) > maxHelpURL || strings.ContainsAny(raw, " \t\r\n\"'<>`\\") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Opaque != "" || u.Hostname() == "" ||
		!(slices.Contains(hosts, AnyHelpHost) || slices.Contains(hosts, strings.ToLower(u.Hostname()))) {
		return ""
	}
	return u.String()
}

// maxRuleIDBytes and the rule id charset (section 4.5.3: a rule-id
// charset and length limit).
const maxRuleIDBytes = 128

func validRuleID(id string) bool {
	if id == "" || len(id) > maxRuleIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-', c == ':', c == '/':
		default:
			return false
		}
	}
	return true
}

// cweTagForms is the table of rule-tag spellings that name a CWE id, walked
// top-down with the first matching prefix winning (longest first). A tag is
// compared lowercased and trimmed; what follows the prefix must be the number
// alone or the number then ":" or a space and a title ("CWE-79: Improper
// Neutralization ..."). The Opengrep, CodeQL and GitHub conventions are all
// here; a tag that is none of these is not a CWE reference.
var cweTagForms = []string{"external/cwe/cwe-", "cwe-", "cwe:"}

// maxCWEPerFinding bounds References.CWE; a rule tagged with more is
// truncated (the tags are engine data, never trusted for size).
const maxCWEPerFinding = 16

// cweFromTags maps a rule's tags onto References.CWE: each recognized tag
// becomes "CWE-<n>" (n of one to five digits, no leading zeros, not zero),
// de-duplicated, in first-seen order. Malformed tags are ignored. nil when no
// tag names a CWE, so a finding from an untagged rule is unchanged.
func cweFromTags(tags []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tag := range tags {
		t := strings.ToLower(strings.TrimSpace(tag))
		var rest string
		found := false
		for _, form := range cweTagForms {
			if r, ok := strings.CutPrefix(t, form); ok {
				rest, found = r, true
				break
			}
		}
		if !found {
			continue
		}
		n := 0
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
		if n == 0 || n > 5 || (n < len(rest) && rest[n] != ':' && rest[n] != ' ') {
			continue
		}
		v, err := strconv.Atoi(rest[:n])
		if err != nil || v == 0 {
			continue
		}
		id := "CWE-" + strconv.Itoa(v)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if len(out) == maxCWEPerFinding {
			break
		}
	}
	return out
}

// Adapt maps one decoded SARIF run onto findings through an adapter row.
// A result's own message never reaches the finding (section 9 T8; SARIF
// messages are content-bearing, Bandit quotes the password it found): the
// message is the rule's static title on a RuleText row (RuleTitle), else it
// is templated from the row, the rule id and the engine name. A result whose location or rule id is refused is
// dropped and counted in the coverage.
func Adapt(row AdapterRow, run sarif.Run, o AdaptOptions) ([]secfinding.Finding, Coverage) {
	limit := row.MaxResults
	if limit <= 0 || limit > sarif.MaxResults {
		limit = sarif.MaxResults
	}
	if o.KeepAll {
		limit = math.MaxInt
	}
	cov := Coverage{Truncated: run.Dropped > 0 || run.RulesDropped > 0}
	rules := map[string]sarif.Rule{}
	for _, r := range run.Tool.Rules {
		rules[r.ID] = r
	}
	var out []secfinding.Finding
	files := map[string]bool{}
	for _, res := range run.Results {
		if len(out) >= limit {
			cov.Truncated = true
			break
		}
		rawID := res.RuleID
		var rule sarif.Rule
		if rawID == "" && res.RuleIndex >= 0 && res.RuleIndex < len(run.Tool.Rules) {
			rule = run.Tool.Rules[res.RuleIndex]
			rawID = rule.ID
		} else {
			rule = rules[rawID]
		}
		id := rawID
		if o.RulePrefix != "" {
			id = strings.TrimPrefix(strings.TrimPrefix(id, o.RulePrefix), ".")
		}
		if !validRuleID(id) {
			cov.Skipped = append(cov.Skipped, Skip{Reason: "bad_rule_id"})
			continue
		}
		f := secfinding.Finding{
			Rule:     secfinding.Rule{ID: id},
			Engine:   secfinding.Engine{Driver: row.Name, DriverVersion: o.Engine.Version, EngineDigest: o.Engine.Digest, DatabaseEpoch: o.Engine.DatabaseEpoch},
			Category: row.Category, Severity: adaptSeverity(row, res, rule), Confidence: row.Confidence,
			Scope: o.Scope, Project: secfinding.Project{RootHash: o.ProjectRootHash},
			Message:  "Reported by " + row.Name + " rule " + id,
			Baseline: policy.FindingBaselineUnknown, Status: policy.FindingStatusOpen,
		}
		f.References.CWE = cweFromTags(rule.Tags)
		if row.RuleText && !o.NoRuleText {
			if t := RuleTitle(rule); t != "" {
				f.Message = t
			}
			f.References.HelpURL = HelpLink(rule.HelpURI, row.HelpHosts)
		}
		if o.ResultMessage {
			if t := cleanTitle(res.Message); t != "" {
				f.Message = t
			}
		}
		if len(res.Locations) > 0 {
			l := res.Locations[0]
			rel, why := NormalizeLocation(l.URI, o.ProjectRoot)
			if why != LocOK {
				cov.Skipped = append(cov.Skipped, Skip{Reason: string(why)})
				continue
			}
			f.Location = secfinding.Location{RelPath: rel, StartLine: l.StartLine, EndLine: l.EndLine}
			files[rel] = true
		}
		f.LocalKey = secfinding.LocalKey(o.ProjectRootHash, id, adaptIdentity(row, res, f.Location.RelPath))
		out = append(out, secfinding.Normalize(f))
	}
	cov.FilesScanned = len(files)
	switch {
	case len(out) > 0:
		cov.Outcome = OutcomeFindings
	case o.SelfTestPassed && !o.UnknownMarker && len(cov.Skipped) == 0 && !cov.Truncated:
		cov.Outcome = OutcomeClean
	default:
		cov.Outcome = OutcomeUnknown
		cov.Reason = "no_self_test"
		if o.UnknownMarker {
			cov.Reason = "unknown_marker"
		} else if len(cov.Skipped) > 0 || cov.Truncated {
			cov.Reason = "results_refused"
		}
	}
	return out, cov
}

// adaptIdentity is the location-free identity of a result: the engine's
// own location-free fingerprint when the row names one; otherwise the
// result's partial fingerprints; otherwise, honestly degraded, the
// relative path without the line (a line move keeps the key, a rename
// does not, because no matched text is decoded).
func adaptIdentity(row AdapterRow, res sarif.Result, rel string) secfinding.MatchIdentity {
	if row.Fingerprint != "" {
		if v := res.Fingerprints[row.Fingerprint]; v != "" {
			return secfinding.EngineIdentity(v)
		}
	}
	if len(res.PartialFingerprints) > 0 {
		return PartialFingerprintIdentity(res.PartialFingerprints)
	}
	return secfinding.TextIdentity("path:" + rel)
}

// PartialFingerprintIdentity is the identity a result with these partial
// fingerprints takes when its row names no engine fingerprint: the names
// and values, sorted by name, as one engine identity. It is the one owner
// of that rule, so a caller that must predict the local key of an imported
// finding (the assessment close, secassessclose.LocalKeyFor) builds the
// identity here and cannot drift from the import.
func PartialFingerprintIdentity(partial map[string]string) secfinding.MatchIdentity {
	keys := make([]string, 0, len(partial))
	for k := range partial {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + partial[k] + ";")
	}
	return secfinding.EngineIdentity(b.String())
}

func adaptSeverity(row AdapterRow, res sarif.Result, rule sarif.Rule) secfinding.Severity {
	level := ""
	switch row.SeverityFrom {
	case SeverityFixed:
		return row.Default
	case SeverityFromRuleLevel:
		level = rule.DefaultLevel
	case SeverityFromLevel:
		level = res.Level
		if level == "" {
			level = rule.DefaultLevel
		}
	case SeverityFromResultProperty:
		level = res.Properties[row.SeverityProperty]
	case SeverityFromSecuritySeverity:
		if s, ok := scoreSeverity(rule.SecuritySeverity); ok {
			return s
		}
		if s, ok := scoreSeverity(res.Properties["security-severity"]); ok {
			return s
		}
		level = res.Level
	}
	if s, ok := row.LevelMap[strings.ToLower(level)]; ok {
		return s
	}
	return row.Default
}

// scoreSeverity maps a CVSS-style score onto a severity (GitHub's bands).
func scoreSeverity(v string) (secfinding.Severity, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f < 0 || f > 10 {
		return "", false
	}
	switch {
	case f >= 9:
		return policy.FindingSeverityCritical, true
	case f >= 7:
		return policy.FindingSeverityHigh, true
	case f >= 4:
		return policy.FindingSeverityMedium, true
	case f > 0:
		return policy.FindingSeverityLow, true
	}
	return policy.FindingSeverityInfo, true
}
