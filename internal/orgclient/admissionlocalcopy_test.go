package orgclient

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
	"github.com/marmutapp/superbased-observer/internal/policyfam"
	"github.com/marmutapp/superbased-observer/internal/policyfam/admission"
)

// TestLocalCopyOfOrgAdmissionTable pins the stripping rule, one row per
// part of the body it touches.
func TestLocalCopyOfOrgAdmissionTable(t *testing.T) {
	base := admission.BodyV1{
		Mode: "enforce",
		Criteria: []admission.CriterionBodyV1{
			{ID: "uc", Type: string(admission.TypeValidUseCase), Name: "Support only", Decision: "deny"},
			{ID: "topics", Type: string(admission.TypeDeniedTopics), Topics: []string{"weapons"}, Decision: "deny"},
			{ID: "c1", Type: string(admission.TypeCustom), Decision: "ask"},
		},
		Prefilter: admission.PrefilterBodyV1{MaxMessageBytes: 100},
		Allow:     &admission.AllowBodyV1{Models: []string{"gpt-5*"}},
		Rate:      &admission.RateBodyV1{PerInstance: &admission.InstanceRateBodyV1{Requests: 5, WindowSeconds: 60}},
	}
	for _, tc := range []struct {
		name          string
		edit          func(b *admission.BodyV1)
		wantJudged    []string
		wantNotCopied []string
		wantCriteria  []string
	}{
		{
			"judged criteria removed, deterministic kept", func(*admission.BodyV1) {},
			[]string{"Support only", "c1"},
			nil,
			[]string{"topics"},
		},
		{
			"secret_remote_judge removed", func(b *admission.BodyV1) { b.SecretRemoteJudge = "deny" },
			[]string{"Support only", "c1"},
			[]string{"secret_remote_judge"},
			[]string{"topics"},
		},
		{
			"order and chain not copied", func(b *admission.BodyV1) { b.Order = []string{"topics"}; b.Chain = true },
			[]string{"Support only", "c1"},
			[]string{"order", "chain"},
			[]string{"topics"},
		},
		{
			"no judged criteria", func(b *admission.BodyV1) { b.Criteria = b.Criteria[1:2] },
			nil, nil,
			[]string{"topics"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := base
			b.Criteria = append([]admission.CriterionBodyV1(nil), base.Criteria...)
			tc.edit(&b)
			cp := LocalCopyOfOrgAdmission("Acme", 7, b)
			if !reflect.DeepEqual(cp.JudgedRemoved, tc.wantJudged) {
				t.Errorf("JudgedRemoved = %v, want %v", cp.JudgedRemoved, tc.wantJudged)
			}
			if !reflect.DeepEqual(cp.NotCopied, tc.wantNotCopied) {
				t.Errorf("NotCopied = %v, want %v", cp.NotCopied, tc.wantNotCopied)
			}
			var ids []string
			for _, c := range cp.Body.Criteria {
				ids = append(ids, c.ID)
			}
			if !reflect.DeepEqual(ids, tc.wantCriteria) {
				t.Errorf("criteria = %v, want %v", ids, tc.wantCriteria)
			}
			if cp.Body.Mode != "enforce" || cp.Body.SecretRemoteJudge != "" || cp.Body.Order != nil || cp.Body.Chain {
				t.Errorf("body = %+v", cp.Body)
			}
			if cp.Body.Allow == nil || cp.Body.Rate == nil || cp.Body.Prefilter.MaxMessageBytes != 100 {
				t.Errorf("allow / rate / prefilter not kept: %+v", cp.Body)
			}
			if cp.Org != "Acme" || cp.Version != 7 {
				t.Errorf("org/version = %q/%d", cp.Org, cp.Version)
			}
		})
	}
}

// TestUnenrolCopiesOrgAdmissionWithoutJudged: the sign-out copies the last
// accepted org admission.input body through the copier, without its judged
// rules, names the version in the step detail, and the preview (the Leave
// dialog) says the same before the leave.
func TestUnenrolCopiesOrgAdmissionWithoutJudged(t *testing.T) {
	ctx := context.Background()
	srv, _ := leaveServer(t, http.StatusNoContent)
	s := newAgentStore(t)
	bs := &memBearerStore{}
	c := newTestClient(t, s, bs)
	enrolFixture(t, s, bs, srv.URL)
	orgKey := OrgKey(srv.URL, "org-1")
	gen, err := s.BumpEnrolmentGeneration(ctx, orgKey, false)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	c.SetPolicyResourceCacheDir(cacheDir)
	body := admission.BodyV1{
		Mode: "enforce",
		Criteria: []admission.CriterionBodyV1{
			{ID: "uc", Type: string(admission.TypeValidUseCase), Name: "Support only", Definition: "support questions", Decision: "deny"},
			{ID: "topics", Type: string(admission.TypeDeniedTopics), Topics: []string{"weapons"}, Decision: "deny"},
		},
		SecretRemoteJudge: "deny",
	}
	canon, err := admission.CanonicalJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	env := orgcontract.SignedPolicyResource{ID: "default", Version: 12, Family: policyfam.FamilyAdmissionInput, Body: string(canon), BodyHash: "x"}
	raw, _ := json.Marshal(env)
	path := filepath.Join(cacheDir, orgKey, strconv.FormatInt(gen, 10), policyfam.FamilyAdmissionInput+".json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	pre, err := c.AdmissionLocalCopyPreview(ctx)
	if err != nil || pre == nil {
		t.Fatalf("preview = %+v, %v", pre, err)
	}
	if pre.Version != 12 || pre.Org != "Acme" || !reflect.DeepEqual(pre.JudgedRemoved, []string{"Support only"}) {
		t.Errorf("preview = %+v", pre)
	}

	var got []AdmissionLocalCopy
	c.SetAdmissionLocalCopier(func(_ context.Context, cp AdmissionLocalCopy) error {
		got = append(got, cp)
		return nil
	})
	res, err := c.UnenrollWithReport(ctx)
	if err != nil {
		t.Fatalf("UnenrollWithReport: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("copier called %d times, want 1", len(got))
	}
	cp := got[0]
	if cp.Version != 12 || cp.Body.Mode != "enforce" || cp.Body.SecretRemoteJudge != "" {
		t.Errorf("copy = %+v", cp)
	}
	for _, cr := range cp.Body.Criteria {
		if admission.CriterionType(cr.Type).Judged() {
			t.Errorf("judged criterion %q was copied", cr.ID)
		}
	}
	if len(cp.Body.Criteria) != 1 || cp.Body.Criteria[0].ID != "topics" {
		t.Errorf("criteria = %+v", cp.Body.Criteria)
	}
	var row *UnenrolStepResult
	for i := range res.Steps {
		if res.Steps[i].ID == "admission_local_copy" {
			row = &res.Steps[i]
		}
	}
	if row == nil || !row.Ran || row.Err != "" {
		t.Fatalf("step row = %+v", row)
	}
	for _, want := range []string{"version 12", "Support only", "secret_remote_judge"} {
		if !strings.Contains(row.Detail, want) {
			t.Errorf("detail %q does not name %q", row.Detail, want)
		}
	}
	// After the leave nothing is held: the preview answers nil.
	if pre, err := c.AdmissionLocalCopyPreview(ctx); err != nil || pre != nil {
		t.Errorf("preview after leave = %+v, %v", pre, err)
	}
}

// TestUnenrolLocalCopyWithoutCopierIsBestEffort: a process with no copier
// still completes the leave and reports the step's failure.
func TestUnenrolLocalCopyWithoutCopierIsBestEffort(t *testing.T) {
	ctx := context.Background()
	srv, _ := leaveServer(t, http.StatusNoContent)
	s := newAgentStore(t)
	bs := &memBearerStore{}
	c := newTestClient(t, s, bs)
	enrolFixture(t, s, bs, srv.URL)
	orgKey := OrgKey(srv.URL, "org-1")
	gen, err := s.BumpEnrolmentGeneration(ctx, orgKey, false)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	c.SetPolicyResourceCacheDir(cacheDir)
	canon, _ := admission.CanonicalJSON(admission.BodyV1{Mode: "observe"})
	raw, _ := json.Marshal(orgcontract.SignedPolicyResource{ID: "default", Version: 3, Family: policyfam.FamilyAdmissionInput, Body: string(canon)})
	path := filepath.Join(cacheDir, orgKey, strconv.FormatInt(gen, 10), policyfam.FamilyAdmissionInput+".json")
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := c.UnenrollWithReport(ctx)
	if err != nil {
		t.Fatalf("leave failed: %v", err)
	}
	for _, r := range res.Steps {
		if r.ID == "admission_local_copy" && r.Err == "" {
			t.Errorf("step = %+v, want a reported failure", r)
		}
	}
	if enr, _ := s.LoadEnrolment(ctx); enr != nil {
		t.Error("enrolment survived")
	}
}
