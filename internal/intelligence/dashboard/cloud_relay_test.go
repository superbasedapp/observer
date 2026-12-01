package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudrelay"
)

// TestCloudRelayConsentGate pins the relay card's consent gate (lane CCP-C):
// enable without the current consent text version runs nothing (409); with
// it, the child is `cloud relay enable --consent <version> --json`, the
// answer is not cacheable, and the child's JSON is relayed.
func TestCloudRelayConsentGate(t *testing.T) {
	for _, body := range []string{`{}`, `{"consent_version":"ccp-relay-consent-v0"}`, `{"consent_version":""}`} {
		runner := &fakeCloudRunner{}
		srv, _ := newCloudConsentTestServer(t, &fakeCloudProbe{}, runner)
		rec := postJSON(srv.handleCloudRelayEnable, "/api/cloud/relay/enable", body)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "consent_required") {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
		if len(runner.calls()) != 0 {
			t.Fatalf("%s: the child ran without consent: %v", body, runner.calls())
		}
	}

	runner := &fakeCloudRunner{output: "warming up\n" + `{"ok":true,"key_id":"0123456789abcdef","token":"sborl_x"}` + "\n"}
	srv, _ := newCloudConsentTestServer(t, &fakeCloudProbe{}, runner)
	rec := postJSON(srv.handleCloudRelayEnable, "/api/cloud/relay/enable", `{"consent_version":"`+cloudrelay.ConsentVersion+`","rotate":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the token answer is cacheable")
	}
	want := []string{"enable", "--consent", cloudrelay.ConsentVersion, "--rotate", "--json"}
	if calls := runner.calls(); len(calls) != 1 || calls[0] != "relay" || !equalArgs(runner.argsFor(0), want) {
		t.Fatalf("calls %v args %v", calls, runner.argsFor(0))
	}
	var resp struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || !resp.OK || !strings.Contains(string(resp.Result), `"key_id"`) {
		t.Fatalf("resp %s (%v)", rec.Body.String(), err)
	}
}

func TestCloudRelayOtherRoutes(t *testing.T) {
	runner := &fakeCloudRunner{output: `{"on":false,"reason":"not_opted_in"}` + "\n"}
	srv, _ := newCloudConsentTestServer(t, &fakeCloudProbe{}, runner)
	rec := httptest.NewRecorder()
	srv.handleCloudRelayStatus(rec, httptest.NewRequest(http.MethodGet, "/api/cloud/relay", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "not_opted_in") {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	_ = postJSON(srv.handleCloudRelayDisable, "/api/cloud/relay/disable", `{}`)
	_ = postJSON(srv.handleCloudRelayPull, "/api/cloud/relay/pull", `{}`)
	if got := runner.calls(); len(got) != 3 || !equalArgs(runner.argsFor(1), []string{"disable", "--json"}) || !equalArgs(runner.argsFor(2), []string{"pull", "--json"}) {
		t.Fatalf("calls %v", got)
	}
	unwired, _ := newCloudTestServer(t)
	if rec := postJSON(unwired.handleCloudRelayPull, "/api/cloud/relay/pull", `{}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unwired %d", rec.Code)
	}
}
