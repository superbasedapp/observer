package seccloud

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// ocsfRow is the part of one Prowler OCSF row a scan reads: the check, its
// status, the account and the resource's id and region. The resource's own
// settings (resources[].data) are never decoded or kept.
type ocsfRow struct {
	StatusCode string `json:"status_code"`
	StatusID   int    `json:"status_id"`
	Severity   string `json:"severity"`
	Metadata   struct {
		EventCode string `json:"event_code"`
		Product   struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"product"`
	} `json:"metadata"`
	Cloud struct {
		Provider string `json:"provider"`
		Region   string `json:"region"`
		Account  struct {
			UID string `json:"uid"`
		} `json:"account"`
		Org struct {
			UID string `json:"uid"`
		} `json:"org"`
	} `json:"cloud"`
	Resources []struct {
		UID    string `json:"uid"`
		Region string `json:"region"`
	} `json:"resources"`
	FindingInfo struct {
		Analytic struct {
			UID string `json:"uid"`
		} `json:"analytic"`
	} `json:"finding_info"`
}

// Reasons a read run is not checked in full.
const (
	ReasonNoResults        = "no_results"
	ReasonProwlerErrors    = "prowler_errors"
	ReasonCheckListUnknown = "check_list_unknown"
	ReasonPartlyChecked    = "partly_checked"
)

// OCSF status ids Prowler writes: 3 is a row the customer's own Prowler
// mutelist suppressed.
const ocsfSuppressed = 3

// ReadInput is what Read needs.
type ReadInput struct {
	// Account is the registered account the results must all be about.
	Account Account
	// RootHash is the account subject's project root hash.
	RootHash string
	// Planned are the checks the run was to run. Nil for an imported file:
	// only the checks in the file are known.
	Planned []string
	// Imported: the results came from a file, not a run here. A file cannot
	// vouch for a region, resource or tag it was not run on, so, as after
	// an error, an older finding closes only where the file holds a passing
	// row for the same check and resource (Results.PartOf).
	Imported bool
	// Errors is how many ERROR or CRITICAL lines Prowler logged during the
	// run (CountLogErrors). Prowler finishes with exit 0 when a region or a
	// service is throttled or denied, so after an error an older finding
	// closes only where this run returned a passing row for the same check
	// and resource, and the run never reads clean.
	Errors int
	// PlanUnknown: Prowler's list of checks could not be read, so which
	// checks returned nothing is not known and the run is not checked in
	// full.
	PlanUnknown bool
}

// Results is a read results file.
type Results struct {
	Findings []secfinding.Finding
	Coverage secscan.Coverage
	// Version is the Prowler version the file names.
	Version string
	// Counts.
	Passed, Failed, Manual, Muted, OtherScope int
	// Checks is how many checks returned a result; NotChecked are the
	// planned checks that returned none, plus the manual ones, sorted.
	Checks     int
	NotChecked []string
	// Errors is ReadInput.Errors.
	Errors int
	// passed are the local keys of the check and resource pairs that
	// returned a passing row.
	passed map[string]bool
	// imported is ReadInput.Imported.
	imported bool
}

// PartOf is how secsvc.RecordSubjectRun reads the part of an older cloud
// finding this run may close. For a run here with no error logged it is
// the finding's check: a check that returned a result was checked in full.
// After an error a region or a service may have gone unread, and an
// imported file may have been limited to some regions, resources or tags,
// or be older than the finding, so for those it is the check only for a
// finding whose resource returned a passing row; every other older finding
// stays open.
func (r Results) PartOf() func(secfinding.Finding) string {
	if r.Errors == 0 && !r.imported {
		return CheckOf
	}
	passed := r.passed
	return func(f secfinding.Finding) string {
		if !passed[f.LocalKey] {
			return ""
		}
		return CheckOf(f)
	}
}

// logError is a log line Prowler writes at ERROR or CRITICAL ("...
// [Module: ec2_service]\t ERROR: us-west-2 -- ClientError..."). Message text
// that says "ERROR: " counts too, which only keeps more findings open.
var logError = regexp.MustCompile(`(?m)(?:^|\s)(?:ERROR|CRITICAL): `)

// CountLogErrors counts the ERROR and CRITICAL lines in Prowler's output
// streams. A stream cut at its cap counts one more: what was cut may hold
// an error.
func CountLogErrors(stdout, stderr []byte, truncated bool) int {
	n := len(logError.FindAllIndex(stdout, -1)) + len(logError.FindAllIndex(stderr, -1))
	if truncated {
		n++
	}
	return n
}

// severities maps Prowler's severity words.
var severities = map[string]secfinding.Severity{
	"critical":      policy.FindingSeverityCritical,
	"high":          policy.FindingSeverityHigh,
	"medium":        policy.FindingSeverityMedium,
	"low":           policy.FindingSeverityLow,
	"informational": policy.FindingSeverityInfo,
	"info":          policy.FindingSeverityInfo,
}

// RulePrefix is the rule id prefix of a Prowler check.
const RulePrefix = "prowler."

// CheckOf is the part a cloud finding belongs to (its Prowler check), what
// a run that ran the check may close.
func CheckOf(f secfinding.Finding) string {
	if f.Engine.Driver != Driver {
		return ""
	}
	return f.Rule.ID
}

// Read reads Prowler OCSF JSON results about in.Account. It refuses an
// unregistered account, a file that is not Prowler OCSF, and a file holding
// any row about another account or cloud (none is recorded). An Azure row
// about the subscription's Microsoft Entra tenant is counted and left out:
// it is not about the subscription.
func Read(r io.Reader, in ReadInput) (Results, error) {
	var out Results
	a := in.Account
	if err := a.Validate(); err != nil {
		return out, err
	}
	if !a.Registered() {
		return out, ErrNotRegistered
	}
	if info, _ := Info(a.Provider); info.Engine != EngineProwler {
		return out, ErrNotProwler
	}
	rows, err := decodeRows(r)
	if err != nil {
		return out, err
	}
	out.Errors = in.Errors
	out.imported = in.Imported
	out.passed = map[string]bool{}
	ran := map[string]bool{}
	manual := map[string]bool{}
	for _, row := range rows {
		if !strings.EqualFold(row.Metadata.Product.Name, "prowler") {
			return Results{}, ErrNotOCSF
		}
		check := row.Metadata.EventCode
		if check == "" {
			check = row.FindingInfo.Analytic.UID
		}
		if check == "" || len(row.Resources) == 0 {
			return Results{}, ErrNotOCSF
		}
		if row.Cloud.Provider != string(a.Provider) {
			return Results{}, ErrForeignResults
		}
		if !strings.EqualFold(row.Cloud.Account.UID, a.ID) {
			if a.Provider == Azure && row.Cloud.Account.UID != "" && row.Cloud.Account.UID == row.Cloud.Org.UID {
				out.OtherScope++
				continue
			}
			return Results{}, ErrForeignResults
		}
		if out.Version == "" {
			out.Version = row.Metadata.Product.Version
		}
		if row.StatusID == ocsfSuppressed {
			out.Muted++
			ran[check] = true
			continue
		}
		switch strings.ToUpper(row.StatusCode) {
		case "PASS":
			out.Passed++
			ran[check] = true
			out.passed[resourceKey(in, check, row)] = true
		case "FAIL":
			out.Failed++
			ran[check] = true
			out.Findings = append(out.Findings, finding(in, check, row))
		case "MANUAL":
			out.Manual++
			manual[check] = true
		default:
			return Results{}, ErrNotOCSF
		}
	}
	out.Checks = len(ran)
	notChecked := map[string]bool{}
	for c := range manual {
		if !ran[c] {
			notChecked[c] = true
		}
	}
	for _, c := range in.Planned {
		if !ran[c] {
			notChecked[c] = true
		}
	}
	for c := range notChecked {
		out.NotChecked = append(out.NotChecked, c)
	}
	sort.Strings(out.NotChecked)
	out.Coverage = coverage(in, out, ran)
	return out, nil
}

// decodeRows decodes the top-level array a row at a time. An empty file is
// no rows (Prowler wrote nothing).
func decodeRows(r io.Reader) ([]ocsfRow, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrNotOCSF
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, ErrNotOCSF
	}
	var rows []ocsfRow
	for dec.More() {
		var row ocsfRow
		if err := dec.Decode(&row); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotOCSF, err)
		}
		rows = append(rows, row)
	}
	if _, err := dec.Token(); err != nil {
		return nil, ErrNotOCSF
	}
	return rows, nil
}

// where is a row's resource id and region.
func where(row ocsfRow) (uid, region string) {
	res := row.Resources[0]
	region = res.Region
	if region == "" {
		region = row.Cloud.Region
	}
	return res.UID, region
}

// resourceKey is the local key of a check on one resource: a failed row's
// finding has it, and a passing row for the same pair matches it.
func resourceKey(in ReadInput, check string, row ocsfRow) string {
	uid, region := where(row)
	return secfinding.LocalKey(in.RootHash, RulePrefix+check, secfinding.TextIdentity(check+"\x00"+uid+"\x00"+region))
}

// finding is one failed check on one resource, in Observer's own words.
func finding(in ReadInput, check string, row ocsfRow) secfinding.Finding {
	res := row.Resources[0]
	_, region := where(row)
	uid := strings.TrimLeft(res.UID, "/")
	rule := RulePrefix + check
	evidence := check + " " + res.UID + " " + region
	sev, ok := severities[strings.ToLower(row.Severity)]
	if !ok {
		sev = policy.FindingSeverityMedium
	}
	where := res.UID
	if region != "" {
		where += " (" + region + ")"
	}
	return secfinding.Finding{
		LocalKey:         resourceKey(in, check, row),
		Location:         secfinding.Location{RelPath: uid},
		Rule:             secfinding.Rule{ID: rule, Pack: Driver, PackVersion: row.Metadata.Product.Version},
		Category:         policy.FindingMisconfiguration,
		Severity:         sev,
		Confidence:       policy.FindingConfidenceHigh,
		Scope:            policy.FindingScopeManual,
		Project:          secfinding.Project{RootHash: in.RootHash},
		EvidenceRedacted: evidence,
		EvidenceHash:     secfinding.EvidenceHash(evidence),
		Message:          fmt.Sprintf("The cloud check %s did not pass for %s.", check, where),
		FixHint:          "Change this resource's setting so the check passes (the check's name says what it looks for), then scan the account again. A rescan that passes the check closes this finding.",
		Engine:           secfinding.Engine{Driver: Driver, DriverVersion: row.Metadata.Product.Version},
		Status:           policy.FindingStatusOpen,
	}
}

// coverage states what the run checked. Every check that returned a row
// is a part checked in full (Scanned), so the account's older findings of
// that check may close. A check with no row and a manual check are not
// checked: the run is never clean while one is left, and they are listed.
func coverage(in ReadInput, res Results, ran map[string]bool) secscan.Coverage {
	var cov secscan.Coverage
	for c := range ran {
		cov.Scanned = append(cov.Scanned, RulePrefix+c)
	}
	sort.Strings(cov.Scanned)
	cov.FilesScanned = res.Checks
	for _, c := range res.NotChecked {
		cov.Skipped = append(cov.Skipped, secscan.Skip{Path: c, Reason: "not_checked"})
	}
	// Why the run is not checked in full, first that holds. A run that
	// logged an error, or whose check list is unknown, is never clean and
	// is not complete (a Skip says so), even with findings.
	switch {
	case res.Checks == 0:
		cov.Reason = ReasonNoResults
	case res.Errors > 0:
		cov.Reason = ReasonProwlerErrors
	case in.PlanUnknown:
		cov.Reason = ReasonCheckListUnknown
	case len(res.NotChecked) > 0:
		cov.Reason = ReasonPartlyChecked
	}
	if res.Errors > 0 {
		cov.Skipped = append(cov.Skipped, secscan.Skip{Path: "prowler", Reason: ReasonProwlerErrors})
	}
	if in.PlanUnknown {
		cov.Skipped = append(cov.Skipped, secscan.Skip{Path: "prowler", Reason: ReasonCheckListUnknown})
	}
	switch {
	case res.Failed > 0:
		cov.Outcome = secscan.OutcomeFindings
	case cov.Reason != "":
		cov.Outcome = secscan.OutcomeUnknown
	default:
		cov.Outcome = secscan.OutcomeClean
	}
	if in.Imported {
		cov.Notes = append(cov.Notes, "Imported results: only the checks in the file are known; a check the file does not hold is not checked. An older finding closes only where the file holds a passing result for the same check and resource; the others stay open until a scan here or a file that passes them.")
	}
	if res.Errors > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("Prowler reported %d errors: a region or a service it could not read. Older findings on resources it did not return this time stay open; only a passing result closes one.", res.Errors))
	}
	if in.PlanUnknown {
		cov.Notes = append(cov.Notes, "Prowler's list of checks could not be read, so the checks that returned nothing are not known. The account is not checked in full.")
	}
	if len(res.NotChecked) > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d checks returned no result or need a manual review: nothing of that kind exists, or the role could not read it. They are not checked.", len(res.NotChecked)))
	}
	if res.Muted > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d results were muted by your own Prowler mutelist and are not shown.", res.Muted))
	}
	if res.OtherScope > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d results were about the Microsoft Entra tenant, not this subscription, and were not recorded.", res.OtherScope))
	}
	return cov
}

// Listed is Prowler's own list of checks for a scan.
type Listed struct {
	// Planned are the checks the scan runs.
	Planned []string
	// Excluded are the listed checks of the secret-reading family the fixed
	// list does not name (a newer 5.x check); the scan leaves them out.
	Excluded []string
}

// ListedChecks reads Prowler's --list-checks-json answer for provider p,
// leaving out the checks a scan never runs: the fixed list and any check
// of the secret-reading family. A name of the wrong shape refuses the list.
func ListedChecks(out []byte, p Provider) (Listed, error) {
	var l Listed
	var m map[string][]string
	if err := json.Unmarshal(out, &m); err != nil {
		return l, fmt.Errorf("seccloud.ListedChecks: %w", err)
	}
	checks, ok := m[string(p)]
	if !ok {
		return l, fmt.Errorf("seccloud.ListedChecks: no %s checks listed", p)
	}
	fixed := map[string]bool{}
	for _, c := range excludedChecks[p] {
		fixed[c] = true
	}
	for _, c := range checks {
		switch {
		case !checkName.MatchString(c):
			return Listed{}, fmt.Errorf("seccloud.ListedChecks: %q is not a check name", c)
		case fixed[c]:
		case SecretFamily(c):
			l.Excluded = append(l.Excluded, c)
		default:
			l.Planned = append(l.Planned, c)
		}
	}
	return l, nil
}
