package sdkcontract

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/sdkcredsvc"
)

// machine_admission_test.go pins admission-route-cases.json machine_admission
// to what the node serves: the discovery body of a node with no dashboard
// (observer start --no-dashboard) and of one with a dashboard, as the cases
// model them.
func TestMachineAdmissionMatchesTheNode(t *testing.T) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(contractFile(t, "admission-route-cases.json"), &raw); err != nil {
		t.Fatal(err)
	}
	var f struct {
		Path  string `json:"path"`
		Cases []struct {
			ID    string         `json:"id"`
			Local map[string]any `json:"local"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw["machine_admission"], &f); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	asLocal := func(d sdkcredsvc.Discovery) map[string]any {
		b, err := json.Marshal(d.Local)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	headless := asLocal(sdkcredsvc.BuildDiscovery(cfg, sdkcredsvc.Status{}, ""))
	served := asLocal(sdkcredsvc.BuildDiscovery(cfg, sdkcredsvc.Status{}, "http://127.0.0.1:18081"))
	if got, _ := served["admission_url"].(string); !strings.HasSuffix(got, f.Path) {
		t.Fatalf("a node with a dashboard advertises %q, not the contract's path %q", got, f.Path)
	}
	seen := map[string]bool{}
	for _, c := range f.Cases {
		switch c.ID {
		case "answered-admission-unavailable":
			seen[c.ID] = true
			if c.Local["admission_unavailable"] != headless["admission_unavailable"] || headless["admission_url"] != "" {
				t.Fatalf("case %s local %v, the headless node answers %v", c.ID, c.Local, headless)
			}
		case "answered-admission-url":
			seen[c.ID] = true
			if c.Local["admission_url"] != served["admission_url"] {
				t.Fatalf("case %s local %v, a node with a dashboard on 18081 answers %v", c.ID, c.Local, served)
			}
		}
	}
	if len(seen) != 2 {
		t.Fatalf("cases seen %v", seen)
	}
}

// TestMachineAdmissionRecheckIsNamed: the words that tell the developer what
// to do (fix and init_warning) name the re-ask interval the SDKs use
// (recheck_seconds), so the two cannot drift apart.
func TestMachineAdmissionRecheckIsNamed(t *testing.T) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(contractFile(t, "admission-route-cases.json"), &raw); err != nil {
		t.Fatal(err)
	}
	var f struct {
		RecheckSeconds int    `json:"recheck_seconds"`
		Fix            string `json:"fix"`
		InitWarning    string `json:"init_warning"`
		Recovered      string `json:"recovered"`
	}
	if err := json.Unmarshal(raw["machine_admission"], &f); err != nil {
		t.Fatal(err)
	}
	if f.RecheckSeconds <= 0 {
		t.Fatalf("recheck_seconds %d", f.RecheckSeconds)
	}
	every := fmt.Sprintf("every %d seconds", f.RecheckSeconds)
	if !strings.Contains(f.Fix, every) || !strings.Contains(f.InitWarning, every) {
		t.Fatalf("fix %q / init_warning %q do not say %q", f.Fix, f.InitWarning, every)
	}
	if !strings.Contains(f.Recovered, "{url}") {
		t.Fatalf("recovered %q names no {url}", f.Recovered)
	}
}
