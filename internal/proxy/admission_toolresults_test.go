package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestProxyAdmissionPassesToolResults is request R-E of lane
// W1-DETECT-ENGINE (W1 merge, worklist M22): the proxy hands the admitter
// the body's tool-result texts beside the judged turn, so a policy with
// scan_tool_results runs its detectors over them on the node proxy path. The
// judged text stays the user prompt that opened the tool loop.
func TestProxyAdmissionPassesToolResults(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	adm := &fakeAdmitter{}
	p, err := New(Options{AnthropicUpstream: up.URL, Upstreams: map[string]string{"hosted": up.URL}, Sink: &fakeSink{}, Admitter: adm})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()

	body := `{"messages":[` +
		`{"role":"user","content":"read the config file"},` +
		`{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read","input":{}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"db_password = hunter2"}]}]}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/up/hosted/v1/messages", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()

	adm.mu.Lock()
	defer adm.mu.Unlock()
	if !adm.called {
		t.Fatal("admitter was not consulted")
	}
	if adm.gotText != "read the config file" {
		t.Errorf("judged text = %q, want the prompt that opened the loop", adm.gotText)
	}
	if len(adm.gotToolResults) != 1 || adm.gotToolResults[0] != "db_password = hunter2" {
		t.Errorf("tool results = %q, want the one tool result text", adm.gotToolResults)
	}
}
