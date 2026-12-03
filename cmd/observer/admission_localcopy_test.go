package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/orgclient"
	policyfamadmission "github.com/marmutapp/superbased-observer/internal/policyfam/admission"
)

// TestAdmissionLocalCopyWriter: the sign-out's copy (apps seam 2.8) lands
// in [observability.admission] through the editor's writer, keeps the D1
// allow-list and rate, records copied_from, and the engine input built from
// the saved config carries them; a later edit on this machine clears the
// copy record.
func TestAdmissionLocalCopyWriter(t *testing.T) {
	home := t.TempDir()
	pinToolHomesAt(t, home)
	path := filepath.Join(home, ".observer", "config.toml")
	body := policyfamadmission.BodyV1{
		Mode: "enforce",
		Criteria: []policyfamadmission.CriterionBodyV1{
			{ID: "uc", Type: "valid_use_case", Name: "Support only", Definition: "support", Decision: "deny"},
			{ID: "topics", Type: "denied_topics", Topics: []string{"weapons"}, Decision: "deny", Severity: "high"},
		},
		Prefilter: policyfamadmission.PrefilterBodyV1{MaxMessageBytes: 2048},
		Allow:     &policyfamadmission.AllowBodyV1{Models: []string{"gpt-5*"}, Providers: []string{"openai"}},
		Rate:      &policyfamadmission.RateBodyV1{PerInstance: &policyfamadmission.InstanceRateBodyV1{Requests: 10, WindowSeconds: 60}},
	}
	cp := orgclient.LocalCopyOfOrgAdmission("Acme", 12, body)
	if err := admissionLocalCopyWriter("")(context.Background(), cp); err != nil {
		t.Fatalf("copy: %v", err)
	}
	cfg, err := config.Load(config.LoadOptions{GlobalPath: path})
	if err != nil {
		t.Fatal(err)
	}
	ac := cfg.Observability.Admission
	if !ac.Enabled || ac.Mode != "enforce" || len(ac.Criterion) != 1 || ac.Criterion[0].ID != "topics" {
		t.Fatalf("admission = %+v", ac)
	}
	if !reflect.DeepEqual(ac.Allow.Models, []string{"gpt-5*"}) || ac.Rate.PerInstance.Requests != 10 || ac.Prefilter.MaxMessageBytes != 2048 {
		t.Errorf("allow / rate / prefilter = %+v %+v %+v", ac.Allow, ac.Rate, ac.Prefilter)
	}
	if ac.CopiedFrom.Org != "Acme" || ac.CopiedFrom.Version != 12 || !reflect.DeepEqual(ac.CopiedFrom.JudgedRemoved, []string{"Support only"}) || ac.CopiedFrom.CopiedAt == "" {
		t.Errorf("copied_from = %+v", ac.CopiedFrom)
	}
	if c := appsAdmissionCopy(cfg, false); c == nil || c.Version != 12 {
		t.Errorf("status copy = %+v", c)
	}
	if c := appsAdmissionCopy(cfg, true); c != nil {
		t.Errorf("signed in, the status shows a copy: %+v", c)
	}

	// An edit here is no longer the copy.
	// An editor that does not send allow / rate keeps them.
	raw, _ := json.Marshal(admissionEditorPolicy{Mode: "observe"})
	if err := admissionPolicyPersister("")(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if cfg, err = config.Load(config.LoadOptions{GlobalPath: path}); err != nil || cfg.Observability.Admission.Allow.Models == nil || cfg.Observability.Admission.Rate.PerInstance.Requests != 10 {
		t.Fatalf("absent allow / rate were not kept: %+v %v", cfg.Observability.Admission, err)
	}
	// Sent empty, they are cleared.
	raw, _ = json.Marshal(admissionEditorPolicy{Mode: "observe", Allow: &policyfamadmission.AllowBodyV1{}, Rate: &policyfamadmission.RateBodyV1{}})
	if err := admissionPolicyPersister("")(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	cfg, err = config.Load(config.LoadOptions{GlobalPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Observability.Admission.CopiedFrom.Version != 0 || cfg.Observability.Admission.Allow.Models != nil {
		t.Errorf("after an edit: copied_from %+v allow %+v", cfg.Observability.Admission.CopiedFrom, cfg.Observability.Admission.Allow)
	}
}
