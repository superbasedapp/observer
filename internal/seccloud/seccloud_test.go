package seccloud

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// The fixture is real Prowler 5.55.0 output from a run against a local AWS
// stand-in (moto) holding one public bucket, trimmed to four rows and with
// the resource settings removed.
func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/aws-run.ocsf.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func registered() Account {
	return Account{Provider: AWS, ID: "123456789012", Profile: "standin", AcceptedAt: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}
}

// A full run: the scan's argument list passes the check and excludes the
// secret-reading checks, and the results become one finding per failed
// check, with the checks that ran named as parts and a planned check that
// returned nothing listed as not checked.
func TestFullRun(t *testing.T) {
	a := registered()
	args, err := Args(a, ScanPlan{OutputDir: "/tmp/run", OutputName: "out", Services: []string{"s3"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "awslambda_function_no_secrets_in_code") || !slices.Contains(args, "standin") {
		t.Fatalf("args = %v", args)
	}
	planned := []string{"s3_bucket_public_access", "s3_bucket_level_public_access_block", "s3_bucket_policy_public_write_access", "s3_bucket_public_write_acl", "s3_access_point_public_access_block"}
	res, err := Read(bytes.NewReader(fixture(t)), ReadInput{Account: a, RootHash: "h", Planned: planned})
	if err != nil {
		t.Fatal(err)
	}
	if res.Failed != 2 || res.Passed != 2 || len(res.Findings) != 2 || res.Version != "5.55.0" {
		t.Fatalf("res = %+v", res)
	}
	sev := map[string]string{}
	for _, f := range res.Findings {
		if f.Category != policy.FindingMisconfiguration || f.Location.RelPath != "arn:aws:s3:::open-bucket-c2" || f.LocalKey == "" {
			t.Errorf("finding = %+v", f)
		}
		sev[f.Rule.ID] = string(f.Severity)
	}
	if sev["prowler.s3_bucket_public_access"] != "critical" || sev["prowler.s3_bucket_level_public_access_block"] != "high" {
		t.Errorf("severities = %v", sev)
	}
	if res.Coverage.Outcome != secscan.OutcomeFindings || len(res.Coverage.Scanned) != 4 {
		t.Errorf("coverage = %+v", res.Coverage)
	}
	if !slices.Equal(res.NotChecked, []string{"s3_access_point_public_access_block"}) {
		t.Errorf("not checked = %v", res.NotChecked)
	}
}

// A clean result: every row of an imported file passed, so the account is
// clean and nothing is left not checked.
func TestCleanResult(t *testing.T) {
	b := bytes.ReplaceAll(fixture(t), []byte(`"status_code": "FAIL"`), []byte(`"status_code": "PASS"`))
	res, err := Read(bytes.NewReader(b), ReadInput{Account: registered(), RootHash: "h", Imported: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 || res.Passed != 4 || res.Coverage.Outcome != secscan.OutcomeClean || len(res.NotChecked) != 0 {
		t.Fatalf("res = %+v", res)
	}
}

// Safety: an unregistered account is refused, results about another
// account are refused whole, and an option Observer never passes is
// refused.
func TestRefusals(t *testing.T) {
	a := registered()
	a.AcceptedAt = time.Time{}
	if _, err := Read(bytes.NewReader(fixture(t)), ReadInput{Account: a, RootHash: "h"}); !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("unregistered: err = %v", err)
	}
	other := registered()
	other.ID = "210987654321"
	if res, err := Read(bytes.NewReader(fixture(t)), ReadInput{Account: other, RootHash: "h"}); !errors.Is(err, ErrForeignResults) || len(res.Findings) != 0 {
		t.Fatalf("foreign: err = %v, findings = %d", err, len(res.Findings))
	}
	for _, bad := range [][]string{{"aws", "--fixer"}, {"aws", "--scan-secrets-validate"}, {"aws", "--profile", "--push-to-cloud"}, {"aws", "--output-bucket", "b"}} {
		if err := CheckArgs(bad); !errors.Is(err, ErrForbiddenArg) {
			t.Errorf("CheckArgs(%v) = %v", bad, err)
		}
	}
}

// A run that logged an error (a region or a service Prowler could not
// read; Prowler still exits 0) closes an older finding only where this run
// returned a passing row for the same check and resource. An older finding
// on a resource the run did not return stays open, and the run is never
// clean or complete. An imported file follows the same closing rule with no
// error logged (SEC-1): only a run here closes a check everywhere it ran.
func TestErrorsKeepUnreadFindingsOpen(t *testing.T) {
	a := registered()
	in := ReadInput{Account: a, RootHash: "h", Imported: true}
	// The older findings: the policy check failed on the run's bucket and on
	// a bucket in a region the new run could not read.
	older := func(uid, region string) string {
		b := bytes.Replace(fixture(t), []byte(`"status_code": "PASS"`), []byte(`"status_code": "FAIL"`), 1)
		b = bytes.ReplaceAll(b, []byte(`"uid": "arn:aws:s3:::open-bucket-c2"`), []byte(`"uid": "`+uid+`"`))
		b = bytes.ReplaceAll(b, []byte(`"region": "us-east-1"`), []byte(`"region": "`+region+`"`))
		res, err := Read(bytes.NewReader(b), in)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			if f.Rule.ID == "prowler.s3_bucket_policy_public_write_access" {
				return f.LocalKey
			}
		}
		t.Fatal("no older finding")
		return ""
	}
	returned := older("arn:aws:s3:::open-bucket-c2", "us-east-1")
	unread := older("arn:aws:s3:::west-bucket", "us-west-2")

	log := []byte("\n2026-12-15 14:00:00,1 [File: ec2_service.py:193] \t[Module: s3_service]\t ERROR: us-west-2 -- ClientError[52]: An error occurred (ServiceUnavailable)\n")
	in.Errors = CountLogErrors(log, nil, false)
	if in.Errors != 1 {
		t.Fatalf("errors = %d", in.Errors)
	}
	res, err := Read(bytes.NewReader(fixture(t)), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Coverage.Reason != ReasonProwlerErrors || len(res.Coverage.Skipped) == 0 || res.Coverage.Outcome != secscan.OutcomeFindings {
		t.Fatalf("coverage = %+v", res.Coverage)
	}
	part := res.PartOf()
	check := RulePrefix + "s3_bucket_policy_public_write_access"
	mk := func(key string) secfinding.Finding {
		return secfinding.Finding{LocalKey: key, Rule: secfinding.Rule{ID: check}, Engine: secfinding.Engine{Driver: Driver}}
	}
	if got := part(mk(returned)); got != check {
		t.Errorf("a passing row on the same resource: part = %q, want %q", got, check)
	}
	if got := part(mk(unread)); got != "" {
		t.Errorf("a resource the run did not return: part = %q, want none (stays open)", got)
	}
	// Without the error an imported file still closes only what it passes:
	// it may have been run on one region, resource or tag, or be older.
	in.Errors = 0
	imp, _ := Read(bytes.NewReader(fixture(t)), in)
	if got := imp.PartOf()(mk(returned)); got != check {
		t.Errorf("import, a passing row on the same resource: part = %q, want %q", got, check)
	}
	if got := imp.PartOf()(mk(unread)); got != "" {
		t.Errorf("import, a resource the file does not hold: part = %q, want none (stays open)", got)
	}
	// A run here without the error closes the check everywhere it ran.
	local := in
	local.Imported = false
	clean, _ := Read(bytes.NewReader(fixture(t)), local)
	if got := clean.PartOf()(mk(unread)); got != check {
		t.Errorf("local run, no error: part = %q, want %q", got, check)
	}
	// Every row passing and an error logged: not clean.
	in.Errors = 1
	pass := bytes.ReplaceAll(fixture(t), []byte(`"status_code": "FAIL"`), []byte(`"status_code": "PASS"`))
	if res, _ := Read(bytes.NewReader(pass), in); res.Coverage.Outcome == secscan.OutcomeClean {
		t.Errorf("a run with errors read clean: %+v", res.Coverage)
	}
}
