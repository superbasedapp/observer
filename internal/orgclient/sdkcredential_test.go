package orgclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/orgcontract"
)

// TestMintSDKCredentialSaysWhyARequestWasRefused: a 400 from the org (an
// app name it will not bind a key to, finding AE-2) reaches the developer
// with the org's own reason, not only a status number.
func TestMintSDKCredentialSaysWhyARequestWasRefused(t *testing.T) {
	var got orgcontract.SDKCredentialRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != orgcontract.AgentSDKCredentialPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "message": "service is not an app name"})
	}))
	defer srv.Close()
	s := newAgentStore(t)
	seedEnrolledNode(t, s, srv.URL, "o1")
	c := newTestClient(t, s, &memBearerStore{bearer: "b"})
	_, err := c.MintSDKCredential(context.Background(), orgcontract.SDKCredentialRequest{Service: "otel"})
	if err == nil || !strings.Contains(err.Error(), "service is not an app name") || !strings.Contains(err.Error(), "400") {
		t.Fatalf("err = %v", err)
	}
	if got.Service != "otel" {
		t.Fatalf("the org got service %q", got.Service)
	}
}
