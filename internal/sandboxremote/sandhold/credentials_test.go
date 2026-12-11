package sandhold

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// The gateway route's create-time credential, tested against our own dated
// fixture (testdata/ours/, not SandHold's contract: it has no file for it).

const (
	testGatewayHost = "gw.acme.example"
	testKey         = "sbo-vk-thisisnotarealkeybutlongenoughtomatch0000000"
	testPlaceholder = "sandhold-ph-0123456789abcdef0123456789abcdef"
)

// ourVector is one of our own fixtures.
type ourVector struct {
	vector
	Ours string `json:"ours"`
}

func loadOurs(t *testing.T, name string) ourVector {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "ours", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var v ourVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Name != name || !strings.HasPrefix(v.Ours, "superbased's own fixture, 2026-12-07") {
		t.Fatalf("%s: not labelled as our own dated fixture (%q)", name, v.Ours)
	}
	return v
}

func gatewaySpec() sandboxremote.BoxSpec {
	return sandboxremote.BoxSpec{
		Labels: map[string]string{sandboxremote.LabelKey: "run1"}, TimeoutSeconds: 900,
		Tier: vocab.TierProxyOnly, Isolation: vocab.ClassContainer,
		AllowHosts: []string{testGatewayHost}, AllowHostsSet: true,
		Credentials: []sandboxremote.BoundCredential{{Name: "ANTHROPIC_API_KEY", Value: testKey, Hosts: []string{testGatewayHost}}},
	}
}

// credNode answers a create with body (after filling it) and status, and
// records every create body and every delete. The create's read-back of
// the box's report (GET .../report) gets the same body: a report keeps the
// id, network and allow list the box was made with.
type credNode struct {
	mu      sync.Mutex
	bodies  []string
	deletes int
}

func (n *credNode) serve(t *testing.T, status int, body string) *Box {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		n.mu.Lock()
		if r.Method == http.MethodPost {
			n.bodies = append(n.bodies, string(b))
		}
		if r.Method == http.MethodDelete {
			n.deletes++
		}
		n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	b, err := NewBox(srv.URL, "k")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fillOurs(s string) string {
	return strings.NewReplacer("<placeholder>", testPlaceholder, "<value>", testKey).Replace(fill(s))
}

// TestOursCreateCredentials: the create sends exactly the fixture's request
// (the value inline, the strict allow list), the answer's placeholder is
// accepted, and nothing the run keeps (the box's extra words, its
// description) carries the value.
func TestOursCreateCredentials(t *testing.T) {
	v := loadOurs(t, "sandbox-create-credentials")
	n := &credNode{}
	b := n.serve(t, v.Status, fillOurs(string(v.Response)))
	info, err := b.Create(context.Background(), gatewaySpec())
	if err != nil {
		t.Fatal(err)
	}
	if len(n.bodies) != 1 {
		t.Fatalf("%d calls", len(n.bodies))
	}
	var got, want any
	if err := json.Unmarshal([]byte(n.bodies[0]), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(fillOurs(string(v.Request))), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the create sent\n%s\nthe fixture's request is\n%s", n.bodies[0], fillOurs(string(v.Request)))
	}
	if s := fmt.Sprintf("%+v %#v", info, info); strings.Contains(s, testKey) {
		t.Fatalf("the box info carries the key: %s", s)
	}
	if info.Extra["network"] != NetworkLimited {
		t.Fatalf("network %q", info.Extra["network"])
	}
}

// TestCreateCredentialsAnswerRefused: an answer that does not show the
// credential bound to exactly the gateway host behind a placeholder, or
// that carries the value, or a network other than the limited one asked,
// is refused and the box deleted, with no value in the refusal.
func TestCreateCredentialsAnswerRefused(t *testing.T) {
	base := func() map[string]any {
		var m map[string]any
		_ = json.Unmarshal([]byte(fillOurs(string(loadOurs(t, "sandbox-create-credentials").Response))), &m)
		return m
	}
	cases := map[string]func(m map[string]any){
		"no credentials (an older node ignored them)": func(m map[string]any) { delete(m, "credentials") },
		"other hosts": func(m map[string]any) {
			m["credentials"] = []any{map[string]any{"name": "ANTHROPIC_API_KEY", "hosts": []any{"api.anthropic.com"}, "placeholder": testPlaceholder}}
		},
		"no placeholder": func(m map[string]any) {
			m["credentials"] = []any{map[string]any{"name": "ANTHROPIC_API_KEY", "hosts": []any{testGatewayHost}}}
		},
		"the value as the placeholder": func(m map[string]any) {
			m["credentials"] = []any{map[string]any{"name": "ANTHROPIC_API_KEY", "hosts": []any{testGatewayHost}, "placeholder": testKey}}
		},
		"the value in another field": func(m map[string]any) { m["owner"] = testKey },
		"an open network":            func(m map[string]any) { m["network"] = "open" },
		"none":                       func(m map[string]any) { m["network"] = "none" },
		"a wider allow list":         func(m map[string]any) { m["allow"] = []any{testGatewayHost, "api.anthropic.com"} },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			m := base()
			edit(m)
			body, _ := json.Marshal(m)
			n := &credNode{}
			b := n.serve(t, http.StatusCreated, string(body))
			_, err := b.Create(context.Background(), gatewaySpec())
			if err == nil {
				t.Fatal("accepted")
			}
			if strings.Contains(err.Error(), testKey) {
				t.Fatalf("the refusal carries the key: %v", err)
			}
			if n.deletes == 0 {
				t.Fatal("the box was not deleted")
			}
		})
	}
}

// TestCreateCredentialsRefusalScrubbed: the node's plain 400 is shown, and
// a value it echoed is never in it.
func TestCreateCredentialsRefusalScrubbed(t *testing.T) {
	v := loadOurs(t, "sandbox-create-credentials-host-not-allowed")
	for _, body := range []string{
		string(v.Response),
		`{"error":"bad credential ` + testKey + `","fix":"do not send ` + testKey + `"}`,
	} {
		n := &credNode{}
		b := n.serve(t, v.Status, body)
		_, err := b.Create(context.Background(), gatewaySpec())
		if err == nil || strings.Contains(err.Error(), testKey) {
			t.Fatalf("got %v", err)
		}
		if !strings.Contains(err.Error(), "the node refused the sandbox") {
			t.Fatalf("the node's message is not shown as its refusal: %v", err)
		}
	}
}

// TestCreateCredentialsChecked: a create the node would refuse is not sent,
// and its refusal never carries the value.
func TestCreateCredentialsChecked(t *testing.T) {
	long := strings.Repeat("x", maxCredentialValue+1)
	cases := map[string]func(*sandboxremote.BoxSpec){
		"bad name":         func(s *sandboxremote.BoxSpec) { s.Credentials[0].Name = "1BAD" },
		"name too long":    func(s *sandboxremote.BoxSpec) { s.Credentials[0].Name = "A" + strings.Repeat("B", 64) },
		"empty value":      func(s *sandboxremote.BoxSpec) { s.Credentials[0].Value = "" },
		"value too long":   func(s *sandboxremote.BoxSpec) { s.Credentials[0].Value = long },
		"a line break":     func(s *sandboxremote.BoxSpec) { s.Credentials[0].Value = testKey + "\n" },
		"a NUL":            func(s *sandboxremote.BoxSpec) { s.Credentials[0].Value = testKey + "\x00" },
		"host not allowed": func(s *sandboxremote.BoxSpec) { s.Credentials[0].Hosts = []string{"api.anthropic.com"} },
		"no host":          func(s *sandboxremote.BoxSpec) { s.Credentials[0].Hosts = nil },
		"no allow list":    func(s *sandboxremote.BoxSpec) { s.AllowHosts = nil },
		"twice": func(s *sandboxremote.BoxSpec) {
			s.Credentials = append(s.Credentials, s.Credentials[0])
		},
		"too many": func(s *sandboxremote.BoxSpec) {
			for i := 0; i < MaxCredentials; i++ {
				s.Credentials = append(s.Credentials, sandboxremote.BoundCredential{Name: fmt.Sprintf("K%d", i), Value: testKey, Hosts: []string{testGatewayHost}})
			}
		},
		"none tier": func(s *sandboxremote.BoxSpec) { s.Tier = vocab.TierNone },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			spec := gatewaySpec()
			edit(&spec)
			n := &credNode{}
			b := n.serve(t, http.StatusCreated, "{}")
			_, err := b.Create(context.Background(), spec)
			if err == nil {
				t.Fatal("sent")
			}
			if len(n.bodies) != 0 {
				t.Fatal("a create the node would refuse was sent")
			}
			if strings.Contains(err.Error(), testKey) {
				t.Fatalf("the refusal carries the key: %v", err)
			}
		})
	}
}

// TestCredentialStringsRedacted: no format verb prints a value.
func TestCredentialStringsRedacted(t *testing.T) {
	bc := sandboxremote.BoundCredential{Name: "K", Value: testKey, Hosts: []string{testGatewayHost}}
	cc := CreateCredential{Name: "K", Value: testKey, Hosts: []string{testGatewayHost}}
	spec := gatewaySpec()
	req, err := createRequest(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		fmt.Sprint(bc), fmt.Sprintf("%v %+v %#v %s", bc, bc, bc, bc),
		fmt.Sprintf("%v %+v %#v %s", cc, cc, cc, cc),
		fmt.Sprintf("%v %+v", spec, spec), fmt.Sprintf("%v %+v", req, req),
	} {
		if strings.Contains(s, testKey) {
			t.Fatalf("printed the value: %s", s)
		}
	}
}

func TestAllowListOffered(t *testing.T) {
	offers := []Offer{
		{Tier: "shielded", Class: vocab.ClassContainer, Networks: []string{NetworkNone, NetworkLimited, NetworkOpen}},
		{Tier: "sealed", Class: vocab.ClassUserspaceKernel, Networks: []string{NetworkOpen}},
	}
	for _, c := range []struct {
		class         vocab.IsoClass
		offered, know bool
	}{
		{vocab.ClassContainer, true, true},
		{vocab.ClassUserspaceKernel, false, true},
		{vocab.ClassHWVM, false, false},
		{"", false, false},
	} {
		o, k := AllowListOffered(offers, c.class)
		if o != c.offered || k != c.know {
			t.Errorf("%s: got %v %v", c.class, o, k)
		}
	}
}
