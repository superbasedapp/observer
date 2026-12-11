package sandhold

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// portal_test.go replays the portal-handoff contract vectors: the link the
// node makes for the client's member, its refusal of a page outside the
// portal, and an older node without the route.

// contractOrigin is the node the contract's vectors were written on.
const contractOrigin = "https://node.example:48000"

const testHandoffCode = "sbh_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"

// handoffNode answers POST /v1/portal/handoff with vector v, written as if
// the node were at its own address, and records the request.
func handoffNode(t *testing.T, v vector, origin func(self string) string) (*Client, *map[string]any) {
	t.Helper()
	got := map[string]any{}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path != v.Method+" "+v.Path {
			t.Errorf("the client called %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("X-API-Key") != "k" && !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("no credential sent")
		}
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("request not JSON: %v", err)
		}
		body := strings.NewReplacer(contractOrigin, origin(srv.URL), "<handoff-code>", testHandoffCode).Replace(fill(string(v.Response)))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(v.Status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return NewClient(srv.URL, "k"), &got
}

func TestContractPortalHandoff(t *testing.T) {
	v := loadVector(t, "portal-handoff")
	c, sent := handoffNode(t, v, func(self string) string { return self })
	link, err := c.PortalHandoff(context.Background(), "/sandboxes", "Observer")
	if err != nil {
		t.Fatal(err)
	}
	if link.URL != c.URL+"/app/#/handoff?code="+testHandoffCode || link.ExpiresAt.IsZero() {
		t.Errorf("link %+v", link)
	}
	var want map[string]any
	_ = json.Unmarshal(v.Request, &want)
	for f := range want {
		if _, ok := (*sent)[f]; !ok {
			t.Errorf("the request lacks %q, which the contract's request has", f)
		}
	}
}

// A link to anywhere but the node's own portal page is never returned.
func TestPortalHandoffRefusesAnotherAddress(t *testing.T) {
	v := loadVector(t, "portal-handoff")
	c, _ := handoffNode(t, v, func(string) string { return "https://elsewhere.example" })
	if _, err := c.PortalHandoff(context.Background(), "", "Observer"); err == nil || !strings.Contains(err.Error(), "not its own portal") {
		t.Fatalf("err %v", err)
	}
}

func TestContractPortalHandoffBadNext(t *testing.T) {
	v := loadVector(t, "portal-handoff-bad-next")
	c, _ := handoffNode(t, v, func(self string) string { return self })
	// The client refuses such a page itself; the node's refusal is the
	// node's words with its code.
	if _, err := c.PortalHandoff(context.Background(), "https://elsewhere.example/", "Observer"); err == nil {
		t.Fatal("a page outside the portal was sent")
	}
	err := c.Do(context.Background(), v.Method, v.Path, map[string]string{"next": "https://elsewhere.example/"}, nil)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != "bad_next" || ae.Msg == "" || ae.Fix == "" {
		t.Fatalf("err %#v", err)
	}
}

// An older node has no route: ErrNoPortalHandoff, so the caller falls back
// to the portal's plain address.
func TestPortalHandoffOlderNode(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	_, err := NewClient(srv.URL, "k").PortalHandoff(context.Background(), "", "Observer")
	if !errors.Is(err, ErrNoPortalHandoff) {
		t.Fatalf("err %v", err)
	}
	if got := PortalURL(srv.URL+"/", "/sandboxes"); got != srv.URL+"/app/#/sandboxes" {
		t.Errorf("plain url %s", got)
	}
	if got := PortalURL(srv.URL, "//evil"); got != srv.URL+"/app/" {
		t.Errorf("plain url with a bad page %s", got)
	}
}

// TestValidPortalPage: a page is a path of the portal's own pages; no
// segment starts with a dash, so `observer sandbox open --page --help`
// (the page /--help) is refused before the node is asked for a link
// (SANDHOLD-CLI-13).
func TestValidPortalPage(t *testing.T) {
	for page, want := range map[string]bool{
		"":                             true,
		"/sandboxes":                   true,
		"/sandboxes/sbx_1":             true,
		"/sandboxes/a-b":               true,
		"/_x":                          true,
		"/9":                           true,
		"/--help":                      false,
		"/-h":                          false,
		"/-h=1":                        false,
		"/sandboxes/-x":                false,
		"/sandboxes/--help":            false,
		"//evil":                       false,
		"sandboxes":                    false,
		"/sandboxes/":                  false,
		"/sandboxes?x=1":               false,
		"/" + strings.Repeat("a", 200): false,
	} {
		if got := ValidPortalPage(page); got != want {
			t.Errorf("ValidPortalPage(%q) = %v, want %v", page, got, want)
		}
	}
}
