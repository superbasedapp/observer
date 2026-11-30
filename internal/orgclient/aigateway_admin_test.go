package orgclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/store"
	"github.com/marmutapp/superbased-observer/internal/testsupport/aigwfake"
)

func enrolAt(t *testing.T, s *store.Store, url string) {
	t.Helper()
	if err := s.WriteEnrolment(context.Background(), store.Enrolment{
		OrgID: "org-1", OrgName: "Acme", OrgServerURL: url + "/", UserID: "scim-42", BearerKeyID: "k",
	}); err != nil {
		t.Fatalf("WriteEnrolment: %v", err)
	}
}

// TestAIGatewayAdminCallsTheEnrolledOrg: the call goes to the enrolment's
// org server with the admin token as the bearer (never the enrolment
// bearer), and any status comes back with its body.
func TestAIGatewayAdminCallsTheEnrolledOrg(t *testing.T) {
	fake := aigwfake.New()
	defer fake.Close()
	s := newAgentStore(t)
	enrolAt(t, s, fake.URL)
	bs := &memBearerStore{bearer: "enrolment-bearer-must-not-be-sent"}
	c := newTestClient(t, s, bs)

	org, err := c.SignedInOrg(context.Background())
	if err != nil || org.URL != fake.URL || org.UserID != "scim-42" || org.OrgName != "Acme" {
		t.Fatalf("SignedInOrg = %+v, %v", org, err)
	}
	rep, err := c.AIGatewayAdmin(context.Background(), aigwfake.Token, http.MethodGet, "/api/org/ai-gateway/upstreams", nil)
	if err != nil || rep.Status != 200 || !strings.Contains(string(rep.Body), `"kinds"`) {
		t.Fatalf("GET upstreams = %d %s, %v", rep.Status, rep.Body, err)
	}
	rep, err = c.AIGatewayAdmin(context.Background(), "sbo-at-wrong", http.MethodGet, "/api/org/ai-gateway/upstreams", nil)
	if err != nil || rep.Status != 401 {
		t.Fatalf("wrong token = %d, %v", rep.Status, err)
	}
	for _, req := range fake.Seen() {
		if strings.Contains(req.Auth, "enrolment-bearer") {
			t.Fatalf("the enrolment bearer was sent: %+v", req)
		}
	}
	if got := fake.Seen()[0].Auth; got != "Bearer "+aigwfake.Token {
		t.Fatalf("auth = %q", got)
	}
}

func TestAIGatewayAdminRefusesBeforeSending(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++ }))
	defer srv.Close()
	s := newAgentStore(t)
	enrolAt(t, s, srv.URL)
	c := newTestClient(t, s, &memBearerStore{})
	cases := []struct {
		name, token, method, path string
		body                      []byte
		want                      string
	}{
		{"other route", aigwfake.Token, "GET", "/api/org/members", nil, "not an AI gateway admin route"},
		{"prefix only", aigwfake.Token, "GET", "/api/org/ai-gateway/", nil, "not an AI gateway admin route"},
		{"dot segment", aigwfake.Token, "GET", "/api/org/ai-gateway/../members", nil, "not an AI gateway admin route"},
		{"empty segment", aigwfake.Token, "GET", "/api/org/ai-gateway//keys", nil, "not an AI gateway admin route"},
		{"query", aigwfake.Token, "GET", "/api/org/ai-gateway/usage?month=1", nil, "not an AI gateway admin route"},
		{"encoded", aigwfake.Token, "GET", "/api/org/ai-gateway/%2e%2e", nil, "not an AI gateway admin route"},
		{"method", aigwfake.Token, "PATCH", "/api/org/ai-gateway/keys", nil, "not an admin call"},
		{"no token", " ", "GET", "/api/org/ai-gateway/keys", nil, "no admin API token"},
		{"oversize body", aigwfake.Token, "PUT", "/api/org/ai-gateway/model-policy", make([]byte, 300<<10), "larger than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.AIGatewayAdmin(context.Background(), tc.token, tc.method, tc.path, tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	if hits != 0 {
		t.Fatalf("a refused call reached the server %d times", hits)
	}
}

func TestAIGatewayAdminNotEnrolled(t *testing.T) {
	c := newTestClient(t, newAgentStore(t), &memBearerStore{})
	if _, err := c.AIGatewayAdmin(context.Background(), aigwfake.Token, "GET", "/api/org/ai-gateway/keys", nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("err = %v, want ErrNotEnrolled", err)
	}
}

func TestAIGatewayAdminBoundsTheAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxAIGatewayAdminBody+10))
	}))
	defer srv.Close()
	s := newAgentStore(t)
	enrolAt(t, s, srv.URL)
	c := newTestClient(t, s, &memBearerStore{})
	if _, err := c.AIGatewayAdmin(context.Background(), aigwfake.Token, "GET", "/api/org/ai-gateway/keys", nil); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
}

// TestAIGatewayAdminFollowsNoRedirect: a 307 or 308 is never followed, so
// neither the body (a provider key) nor the Authorization header reaches the
// redirect target, and the shared client keeps its own redirect policy.
func TestAIGatewayAdminFollowsNoRedirect(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var targetHits int
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { targetHits++ }))
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+r.URL.Path, code)
		}))
		s := newAgentStore(t)
		enrolAt(t, s, origin.URL)
		c := newTestClient(t, s, &memBearerStore{})
		_, err := c.AIGatewayAdmin(context.Background(), aigwfake.Token, http.MethodPost, "/api/org/ai-gateway/upstreams", []byte(`{"secret":"provider-key"}`))
		if err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Fatalf("%d: err = %v", code, err)
		}
		if targetHits != 0 {
			t.Fatalf("%d: the redirect was followed", code)
		}
		if c.httpClient.CheckRedirect != nil {
			t.Fatalf("%d: the shared client's redirect policy was changed", code)
		}
		origin.Close()
		target.Close()
	}
}

// TestAIGatewayAdminRefusesCleartext: the admin token never goes over plain
// http to a host that is not this machine.
func TestAIGatewayAdminRefusesCleartext(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"http://org.example.test", "plain http"},
		{"http://10.0.0.5:8443", "plain http"},
		{"ftp://org.example.test", "only https"},
	}
	for _, tc := range cases {
		s := newAgentStore(t)
		enrolAt(t, s, tc.url)
		c := newTestClient(t, s, &memBearerStore{})
		if _, err := c.AIGatewayAdmin(context.Background(), aigwfake.Token, "GET", "/api/org/ai-gateway/keys", nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want %q", tc.url, err, tc.want)
		}
	}
	for _, ok := range []string{"https://org.example.test", "http://127.0.0.1:8443", "http://localhost:8443", "http://[::1]:8443"} {
		if err := checkAIGatewayAdminTransport(ok); err != nil {
			t.Fatalf("%s refused: %v", ok, err)
		}
	}
}
