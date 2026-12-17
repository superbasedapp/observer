package secverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// The GitLab Code Quality report (lane S2b): GitLab shows it in a merge
// request on every tier (Free, Premium and Ultimate), where the SARIF
// report needs Ultimate. The format is GitLab's subset of the CodeClimate
// format: one JSON array, no byte order mark, each entry with
// description, check_name, fingerprint, severity (info, minor, major,
// critical or blocker), location.path (repository relative, no "./") and
// location.lines.begin. GitLab's parser stops at the first entry its
// schema refuses, so every entry carries every field.

// CodeQualityAnchor is the path an entry with no file of its own (a
// detector that did not finish, the verdict) is reported against: the
// pipeline file that set the check up.
const CodeQualityAnchor = ".gitlab-ci.yml"

// codeQualityEntry is one Code Quality issue.
type codeQualityEntry struct {
	Description string              `json:"description"`
	CheckName   string              `json:"check_name"`
	Fingerprint string              `json:"fingerprint"`
	Severity    string              `json:"severity"`
	Location    codeQualityLocation `json:"location"`
}

type codeQualityLocation struct {
	Path  string           `json:"path"`
	Lines codeQualityLines `json:"lines"`
}

type codeQualityLines struct {
	Begin int `json:"begin"`
}

// codeQualitySeverity maps a finding: a deny blocks the merge, so it is a
// blocker; a flag keeps its own severity on GitLab's scale.
func codeQualitySeverity(a Action, s Severity) string {
	if a == ActionDeny {
		return "blocker"
	}
	switch s {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "major"
	case SeverityMedium:
		return "minor"
	}
	return "info"
}

// codeQualityFingerprint is GitLab's per-issue identity: a digest of the
// finding's own fingerprint (rule, path, occurrence), never of the matched
// text.
func codeQualityFingerprint(parts ...string) string {
	h := sha256.Sum256([]byte("observer-security-verify/codequality\x00" + strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:16])
}

// WriteCodeQuality writes the report as a GitLab Code Quality report: every
// finding, then every detector that did not finish when the policy
// requires it or it is a scan engine (so "not checked" is never an empty,
// clean-looking report), then the verdict when it is not a pass. root is
// the absolute project root with forward slashes; a finding path
// ProjectRelPath refuses fails the write, as for SARIF.
func WriteCodeQuality(w io.Writer, rep Report, root string) error {
	out := []codeQualityEntry{}
	for _, f := range rep.Findings {
		rel, err := ProjectRelPath(root, f.Path)
		if err != nil {
			return fmt.Errorf("secverify.WriteCodeQuality: finding %s: %w", f.RuleID, err)
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		msg := f.Message
		if msg == "" {
			msg = ruleDescription(f)
		}
		out = append(out, codeQualityEntry{
			Description: clipSafe(fmt.Sprintf("%s (%s): %s", f.RuleID, f.Action, msg), 1000),
			CheckName:   f.RuleID,
			Fingerprint: codeQualityFingerprint("finding", f.Fingerprint),
			Severity:    codeQualitySeverity(f.Action, f.Severity),
			Location:    codeQualityLocation{Path: rel, Lines: codeQualityLines{Begin: line}},
		})
	}
	required := map[string]bool{}
	for _, id := range rep.Policy.Require {
		required[id] = true
	}
	for _, c := range rep.Coverage {
		if c.Status == CoverageComplete || c.Status == CoverageOff {
			continue
		}
		if !required[c.Detector] && !IsEngine(c.Detector) {
			continue
		}
		sev := "info"
		if required[c.Detector] {
			sev = "major"
		}
		desc := fmt.Sprintf("%s %s", c.Detector, c.Status)
		if c.Note != "" {
			desc += ": " + c.Note
		}
		out = append(out, codeQualityEntry{
			Description: clipSafe(desc, 1000),
			CheckName:   "observer/coverage/" + c.Detector,
			Fingerprint: codeQualityFingerprint("coverage", c.Detector, string(c.Status)),
			Severity:    sev,
			Location:    codeQualityLocation{Path: CodeQualityAnchor, Lines: codeQualityLines{Begin: 1}},
		})
	}
	if rep.Verdict != VerdictPass {
		out = append(out, codeQualityEntry{
			Description: clipSafe(fmt.Sprintf("observer security verify: %s (%s: %s)", strings.ToUpper(string(rep.Verdict)), rep.Rule, rep.Reason), 1000),
			CheckName:   "observer/verdict",
			Fingerprint: codeQualityFingerprint("verdict", string(rep.Verdict), rep.Rule),
			Severity:    "blocker",
			Location:    codeQualityLocation{Path: CodeQualityAnchor, Lines: codeQualityLines{Begin: 1}},
		})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("secverify.WriteCodeQuality: %w", err)
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
