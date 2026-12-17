package superbased

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// machine_admission_test.go runs admission-route-cases.json machine_admission:
// where the edge route sends admit(), and that it calls nothing when no
// admission check answers on this machine (a node started with
// --no-dashboard).

type machineAdmissionFixture struct {
	Path           string   `json:"path"`
	Outcomes       []string `json:"outcomes"`
	Degraded       string   `json:"degraded"`
	RefusedWhy     string   `json:"refused_why"`
	UnavailableWhy string   `json:"unavailable_why"`
	Reason         string   `json:"reason"`
	InitWarning    string   `json:"init_warning"`
	Fix            string   `json:"fix"`
	RecheckSeconds int      `json:"recheck_seconds"`
	Recovered      string   `json:"recovered"`
	Examples       []struct {
		Route       string `json:"route"`
		Why         string `json:"why"`
		Reason      string `json:"reason"`
		InitWarning string `json:"init_warning"`
	} `json:"examples"`
	InitCases []struct {
		ID          string `json:"id"`
		Destination string `json:"destination"`
		FailClosed  bool   `json:"fail_closed"`
		Expect      struct {
			Route      string `json:"route"`
			Allowed    bool   `json:"allowed"`
			Degraded   string `json:"degraded"`
			HTTPStatus int    `json:"http_status"`
			Why        string `json:"why"`
			Warned     bool   `json:"warned"`
		} `json:"expect"`
	} `json:"init_cases"`
	RecheckCase struct {
		Destination   string         `json:"destination"`
		FailClosed    bool           `json:"fail_closed"`
		MachineAnswer map[string]any `json:"machine_answer"`
		Expect        struct {
			Route     string `json:"route"`
			WhileDown struct {
				Allowed  bool   `json:"allowed"`
				Degraded string `json:"degraded"`
			} `json:"while_down"`
			After struct {
				Allowed  bool   `json:"allowed"`
				Degraded string `json:"degraded"`
			} `json:"after"`
		} `json:"expect"`
	} `json:"recheck_case"`
	Cases []struct {
		ID      string         `json:"id"`
		NodeURL string         `json:"node_url"`
		Outcome string         `json:"outcome"`
		Local   map[string]any `json:"local"`
		Expect  struct {
			URL string `json:"url"`
			Why string `json:"why"`
		} `json:"expect"`
	} `json:"cases"`
}

func machineFixture(t *testing.T) machineAdmissionFixture {
	t.Helper()
	var raw map[string]json.RawMessage
	seamFixture(t, "admission-route-cases.json", &raw)
	var f machineAdmissionFixture
	if err := json.Unmarshal(raw["machine_admission"], &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// render fills a template's {name} placeholders.
func render(tmpl string, kv ...string) string {
	for i := 0; i+1 < len(kv); i += 2 {
		tmpl = strings.ReplaceAll(tmpl, "{"+kv[i]+"}", kv[i+1])
	}
	return tmpl
}

func TestMachineAdmissionStrings(t *testing.T) {
	f := machineFixture(t)
	if f.Path != admissionPath || f.Degraded != DegradedUnavailable || f.Fix != machineAdmissionFix {
		t.Fatalf("path %q degraded %q fix %q", f.Path, f.Degraded, f.Fix)
	}
	if got := strings.Join(f.Outcomes, ","); got != strings.Join([]string{discoveryNotAsked, discoveryRefused, discoveryFailed, discoveryAnswered}, ",") {
		t.Fatalf("outcomes %s", got)
	}
	if render(f.RefusedWhy, "node_url", "%s") != machineRefusedWhy || render(f.UnavailableWhy, "detail", "%s") != machineUnavailableWhy {
		t.Fatalf("why templates differ: %q / %q", machineRefusedWhy, machineUnavailableWhy)
	}
	if render(f.Reason, "why", "") != machineReasonPrefix {
		t.Fatalf("reason prefix %q", machineReasonPrefix)
	}
	if render(f.InitWarning, "route", "%s", "why", "%s") != machineInitWarning {
		t.Fatalf("init warning %q", machineInitWarning)
	}
	if time.Duration(f.RecheckSeconds)*time.Second != machineRecheckEvery || render(f.Recovered, "url", "%s") != machineRecovered {
		t.Fatalf("recheck %s / recovered %q", machineRecheckEvery, machineRecovered)
	}
	for _, e := range f.Examples {
		if got := machineReasonPrefix + e.Why; got != e.Reason {
			t.Errorf("reason %q, want %q", got, e.Reason)
		}
		if got := renderWarning(e.Route, e.Why); got != e.InitWarning {
			t.Errorf("init warning %q, want %q", got, e.InitWarning)
		}
	}
	if got := degradedFix(DegradedUnavailable, 0, ""); got != machineAdmissionFix {
		t.Fatalf("status-0 admission-unavailable fix %q", got)
	}
}

func renderWarning(route, why string) string {
	return strings.Replace(strings.Replace(machineInitWarning, "%s", route, 1), "%s", why, 1)
}

func TestMachineAdmissionCases(t *testing.T) {
	f := machineFixture(t)
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		url, why := machineAdmission(c.NodeURL, c.Outcome, c.Local)
		if url != c.Expect.URL || why != c.Expect.Why {
			t.Errorf("%s: (%q, %q), want (%q, %q)", c.ID, url, why, c.Expect.URL, c.Expect.Why)
		}
	}
}

func TestMachineAdmissionInitCases(t *testing.T) {
	f := machineFixture(t)
	for _, c := range f.InitCases {
		t.Run(c.ID, func(t *testing.T) {
			lc := setup(t)
			t.Setenv("SUPERBASED_DISCOVER", "1")
			node := deadURL(t)
			memInit(t, Options{Destination: c.Destination, NodeURL: node})
			if !discoveryWasRefused(node) {
				t.Fatalf("discovery at %s was not refused", node)
			}
			why := render(f.RefusedWhy, "node_url", node)
			warned := lc.warnings(renderWarning(c.Expect.Route, why))
			if (len(warned) == 1) != c.Expect.Warned {
				t.Fatalf("init warnings %v", lc.warns)
			}
			v := Admit(context.Background(), "hi", AdmitOptions{FailClosed: Bool(c.FailClosed)})
			if v.Allowed != c.Expect.Allowed || v.Degraded != c.Expect.Degraded || v.HTTPStatus != c.Expect.HTTPStatus {
				t.Fatalf("verdict %+v", v)
			}
			if want := render(f.Reason, "why", why); v.Error != want || v.Reason != want {
				t.Fatalf("reason %q / error %q, want %q", v.Reason, v.Error, want)
			}
			// A second admit() makes no call either, and init does not warn again.
			Admit(context.Background(), "hi", AdmitOptions{FailClosed: Bool(c.FailClosed)})
			if n := len(lc.warnings(renderWarning(c.Expect.Route, why))); n != 1 {
				t.Fatalf("init warning logged %d times", n)
			}
			if got := GetDiagnostics().AdmissionDegraded; got != 2 {
				t.Fatalf("counted %d", got)
			}
		})
	}
}

// TestMachineAdmissionRecheckCase: a machine that comes up after Init is
// found by a background re-ask, and admit() then asks it.
func TestMachineAdmissionRecheckCase(t *testing.T) {
	f := machineFixture(t)
	c := f.RecheckCase
	lc := setup(t)
	t.Setenv("SUPERBASED_DISCOVER", "1")
	node := deadURL(t)
	memInit(t, Options{Destination: c.Destination, NodeURL: node})
	if !discoveryWasRefused(node) {
		t.Fatalf("discovery at %s was not refused", node)
	}
	// The machine comes up at the node URL.
	l, err := net.Listen("tcp", strings.TrimPrefix(node, "http://"))
	if err != nil {
		t.Skipf("the dead port was taken meanwhile: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == discoveryPath {
			_ = json.NewEncoder(w).Encode(map[string]any{"api_version": 1, "destination": "local", "local": map[string]any{"admission_url": node + f.Path}})
			return
		}
		_ = json.NewEncoder(w).Encode(c.MachineAnswer)
	}))
	srv.Listener.Close()
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	old := machineRecheckEvery
	machineRecheckEvery = 0
	defer func() { machineRecheckEvery = old }()
	o := AdmitOptions{FailClosed: Bool(c.FailClosed)}
	v := Admit(context.Background(), "hi", o)
	if v.Allowed != c.Expect.WhileDown.Allowed || v.Degraded != c.Expect.WhileDown.Degraded {
		t.Fatalf("while down %+v", v)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if u, _ := machineAdmissionURL(); u != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the re-ask never found the machine")
		}
	}
	v = Admit(context.Background(), "hi", o)
	if v.Allowed != c.Expect.After.Allowed || v.Degraded != c.Expect.After.Degraded {
		t.Fatalf("after %+v", v)
	}
	want := render(f.Recovered, "url", node+f.Path)
	lc.mu.Lock()
	n := 0
	for _, line := range lc.lines {
		if line == want {
			n++
		}
	}
	lc.mu.Unlock()
	if n != 1 {
		t.Fatalf("recovered logged %d times: %v", n, lc.lines)
	}
}
