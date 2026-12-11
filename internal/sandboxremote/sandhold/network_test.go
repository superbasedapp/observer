package sandhold

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// network_test.go: IP-5. A host list in force is sent as network.allow
// (never an open network), strict rides along, and the box's report is read
// back: a box reaching a host no asked entry covers, or an open network, is
// deleted and refused; a report that cannot be read refuses too.

func TestHostRules(t *testing.T) {
	for _, c := range []struct {
		a, h string
		want bool
	}{
		{"github.com", "github.com", true},
		{"GitHub.com.", "github.com", true},
		{"*.github.com", "api.github.com", true},
		{"*.github.com", "*.api.github.com", true},
		{"*.github.com", "github.com", false},
		{"*", "github.com", false},
		{"api.github.com", "*.github.com", false},
		{"pypi.org", "files.pythonhosted.org", false},
	} {
		if got := hostCovered(c.a, c.h); got != c.want {
			t.Errorf("hostCovered(%q, %q) = %v, want %v", c.a, c.h, got, c.want)
		}
	}
	if got := ExtraHosts([]string{"pypi.org", "api.github.com", "evil.example"}, []string{"pypi.org", "*.github.com"}); !reflect.DeepEqual(got, []string{"evil.example"}) {
		t.Errorf("ExtraHosts = %v", got)
	}
	for _, c := range []struct {
		name             string
		local, org       []string
		localSet, orgSet bool
		want             []string
		wantSet          bool
	}{
		{"neither", nil, nil, false, false, nil, false},
		{"local only", []string{"pypi.org", "PyPI.org"}, nil, true, false, []string{"pypi.org"}, true},
		{"org only", nil, []string{"github.com"}, false, true, []string{"github.com"}, true},
		{"org empty narrows to none", []string{"pypi.org"}, []string{}, true, true, []string{}, true},
		{"intersection", []string{"pypi.org", "api.github.com", "evil.example"}, []string{"pypi.org", "*.github.com"}, true, true, []string{"api.github.com", "pypi.org"}, true},
		{"narrower org spelling wins", []string{"*.github.com"}, []string{"api.github.com"}, true, true, []string{"api.github.com"}, true},
	} {
		got, set := NarrowHosts(c.local, c.org, c.localSet, c.orgSet)
		if set != c.wantSet || (c.want != nil && !reflect.DeepEqual(got, c.want)) || (c.want == nil && got != nil) {
			t.Errorf("%s: NarrowHosts = %v %v, want %v %v", c.name, got, set, c.want, c.wantSet)
		}
	}
	for s, want := range map[string]bool{"github.com": true, "*.github.com": true, "localhost": false, "https://x.io": false, "x.io:443": false, "X.io": false, "*": false, "": false, "203.0.113.7": false, "*.113.7": false, "2001:db8::1": false, "api2.example.com": true} {
		if ValidHostEntry(s) != want {
			t.Errorf("ValidHostEntry(%q) != %v", s, want)
		}
	}
}

func TestCreateRequestNetwork(t *testing.T) {
	for _, c := range []struct {
		name string
		spec sandboxremote.BoxSpec
		want *CreateNetwork
	}{
		{"internet, no list, no template: open", sandboxremote.BoxSpec{Tier: vocab.TierInternet}, &CreateNetwork{Open: true}},
		{"internet, strict: open and strict", sandboxremote.BoxSpec{Tier: vocab.TierInternet, StrictNetwork: true}, &CreateNetwork{Open: true, Strict: true}},
		{"internet, template: the template's", sandboxremote.BoxSpec{Tier: vocab.TierInternet, Template: "py"}, nil},
		{"internet, list: allow, never open", sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHostsSet: true, AllowHosts: []string{"pypi.org"}, StrictNetwork: true}, &CreateNetwork{Allow: []string{"pypi.org"}, Strict: true}},
		{"none, no list: nothing asked", sandboxremote.BoxSpec{Tier: vocab.TierNone}, nil},
		{"proxy_only, no list: nothing asked", sandboxremote.BoxSpec{Tier: vocab.TierProxyOnly}, nil},
		// The gateway model route's host list, on proxy_only too.
		{"proxy_only, list: allow", sandboxremote.BoxSpec{Tier: vocab.TierProxyOnly, AllowHostsSet: true, AllowHosts: []string{"gw.example.com"}, StrictNetwork: true}, &CreateNetwork{Allow: []string{"gw.example.com"}, Strict: true}},
		{"internet, list and a bound credential: strict", sandboxremote.BoxSpec{
			Tier: vocab.TierInternet, AllowHostsSet: true, AllowHosts: []string{"pypi.org", "gw.example.com"},
			Credentials: []sandboxremote.BoundCredential{{Name: "K", Value: "v", Hosts: []string{"gw.example.com"}}},
		}, &CreateNetwork{Allow: []string{"pypi.org", "gw.example.com"}, Strict: true}},
		{"internet, list, not strict", sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHostsSet: true, AllowHosts: []string{"pypi.org"}}, &CreateNetwork{Allow: []string{"pypi.org"}}},
	} {
		req, err := createRequest(c.spec)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !reflect.DeepEqual(req.Network, c.want) {
			t.Errorf("%s: network %+v, want %+v", c.name, req.Network, c.want)
		}
	}
	// The none tier reaches no host, so a list on it is refused (the driver
	// never asks one there).
	if _, err := createRequest(sandboxremote.BoxSpec{Tier: vocab.TierNone, AllowHostsSet: true, AllowHosts: []string{"pypi.org"}}); err == nil || !strings.Contains(err.Error(), "none network tier") {
		t.Errorf("a list on the none tier: %v", err)
	}
	// A bound credential needs the list in force (AllowHostsSet), however
	// its hosts are spelled.
	if _, err := createRequest(sandboxremote.BoxSpec{
		Tier: vocab.TierProxyOnly, AllowHosts: []string{"gw.example.com"},
		Credentials: []sandboxremote.BoundCredential{{Name: "K", Value: "v", Hosts: []string{"gw.example.com"}}},
	}); err == nil || !strings.Contains(err.Error(), "allow list") {
		t.Errorf("a bound credential with no list in force: %v", err)
	}
	if _, err := createRequest(sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHostsSet: true, AllowHosts: []string{"https://x.io/a"}}); err == nil {
		t.Error("a URL was sent as an allow entry")
	}
	// SandHold reads an empty allow list as no list (AllowSet is
	// len(Allow) > 0 on the node), so it is never sent as network:{}.
	if _, err := createRequest(sandboxremote.BoxSpec{Tier: vocab.TierInternet, AllowHostsSet: true}); err == nil || !strings.Contains(err.Error(), "none tier") {
		t.Errorf("an empty list on the internet tier: %v", err)
	}
}

// netNode is a node that creates sb1. As SandHold does, its report keeps
// the network the box was made with (allow and network as they were at the
// create), and only GET /v1/sandboxes/{id}/network serves the live one
// (allow as it is now, mode and defaultAction), so a box widened after its
// create shows only there.
type netNode struct {
	srv       *httptest.Server
	mu        sync.Mutex
	created   map[string]any
	deleted   int
	deleteErr bool
	extended  int
	reports   int
	reportErr bool
	// allow is the box's live allow list; the report keeps the list it had
	// at the create (madeAllow).
	allow     []string
	madeAllow []string
	network   string
	// raw, when not nil, is the report's body as sent.
	raw *string
	// The live network: netReads counts the reads, mode and defaultAction
	// are served as set, netErr answers 500, noPolicy the node's 404 "no
	// network policy", and netRaw, when not nil, is the body as sent.
	netReads      int
	mode          string
	defaultAction string
	netErr        bool
	noPolicy      bool
	netRaw        *string
}

func newNetNode(t *testing.T) *netNode {
	n := &netNode{network: NetworkLimited, mode: NetworkLimited, defaultAction: "deny"}
	n.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		defer n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &n.created)
			n.madeAllow = append([]string(nil), n.allow...)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sb1", "state": "Running", "isolation": "shielded", "network": n.network})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sb1/network":
			n.netReads++
			switch {
			case n.netErr:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":"engine unreachable"}`)
			case n.noPolicy:
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":"no network policy"}`)
			case n.netRaw != nil:
				_, _ = io.WriteString(w, *n.netRaw)
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"mode": n.mode, "defaultAction": n.defaultAction, "allow": n.allow})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sb1/timeout":
			n.extended++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sb1", "expiresAt": time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sb1/report":
			n.reports++
			if n.reportErr {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":"report store down"}`)
				return
			}
			if n.raw != nil {
				_, _ = io.WriteString(w, *n.raw)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sb1", "allow": n.madeAllow, "network": n.network, "isolation": "shielded"})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/sandboxes/sb1":
			if n.deleteErr {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"error":"engine busy"}`)
				return
			}
			n.deleted++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not found"}`)
		}
	}))
	t.Cleanup(n.srv.Close)
	return n
}

func TestCreateReadsBackHosts(t *testing.T) {
	spec := sandboxremote.BoxSpec{Tier: vocab.TierInternet, TimeoutSeconds: 60, AllowHostsSet: true, AllowHosts: []string{"pypi.org", "*.github.com"}, StrictNetwork: true}
	for _, c := range []struct {
		name      string
		allow     []string
		network   string
		reportErr bool
		refused   string
	}{
		{"within", []string{"pypi.org", "api.github.com"}, NetworkLimited, false, ""},
		{"more hosts", []string{"pypi.org", "registry.npmjs.org"}, NetworkLimited, false, "registry.npmjs.org"},
		{"open", nil, NetworkOpen, false, "open network"},
		{"no report", nil, NetworkLimited, true, "could not be read back"},
	} {
		n := newNetNode(t)
		n.allow, n.network, n.reportErr = c.allow, c.network, c.reportErr
		readBackCase(t, n, spec, c.name, c.refused)
	}
	// Reports that leave something out are not trusted (S1).
	raw := func(s string) *string { return &s }
	for _, c := range []struct {
		name    string
		body    *string
		refused string
	}{
		{"empty body", raw(""), "names no sandbox"},
		{"empty object", raw(`{}`), "names no sandbox"},
		{"another sandbox", raw(`{"id":"sb2","network":"limited","allow":["pypi.org"]}`), "names sandbox sb2"},
		{"no network word", raw(`{"id":"sb1","allow":["pypi.org"]}`), "does not say which network"},
		{"unknown network word", raw(`{"id":"sb1","network":"mostly","allow":["pypi.org"]}`), "does not know"},
		{"limited without allow", raw(`{"id":"sb1","network":"limited"}`), "does not list the hosts"},
		{"limited, allow null", raw(`{"id":"sb1","network":"limited","allow":null}`), "does not list the hosts"},
		{"a secret added a host", raw(`{"id":"sb1","network":"limited","allow":["pypi.org"],"allowFromSecrets":{"T":["evil.example.com"]}}`), "evil.example.com"},
		{"limited, empty allow", raw(`{"id":"sb1","network":"limited","allow":[]}`), ""},
		{"none", raw(`{"id":"sb1","network":"none","allow":[]}`), ""},
		{"an open gateway", raw(`{"id":"sb1","network":"limited","allow":["pypi.org"],"openGateway":true}`), "openGateway true"},
		{"a gateway named", raw(`{"id":"sb1","network":"none","allow":[],"openGateway":"egress-1"}`), "openGateway"},
		{"gateway false", raw(`{"id":"sb1","network":"limited","allow":["pypi.org"],"openGateway":false}`), ""},
		{"gateway null", raw(`{"id":"sb1","network":"limited","allow":["pypi.org"],"openGateway":null}`), ""},
		{"a secret within the list", raw(`{"id":"sb1","network":"limited","allow":["pypi.org","api.github.com"],"allowFromSecrets":{"GH":["api.github.com"]}}`), ""},
	} {
		n := newNetNode(t)
		n.raw = c.body
		readBackCase(t, n, spec, c.name, c.refused)
	}
}

// readBackCase creates a box on n and checks the create's network, then
// the refusal naming refused and the delete (or, with refused "", that the
// box was kept).
func readBackCase(t *testing.T, n *netNode, spec sandboxremote.BoxSpec, name, refused string) {
	t.Helper()
	b, err := NewBox(n.srv.URL, boxKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Create(context.Background(), spec)
	n.mu.Lock()
	netAsked, _ := n.created["network"].(map[string]any)
	deleted := n.deleted
	n.mu.Unlock()
	if netAsked["open"] != nil || netAsked["strict"] != true || len(netAsked["allow"].([]any)) != 2 {
		t.Errorf("%s: the create asked network %v", name, netAsked)
	}
	if refused == "" {
		if err != nil || deleted != 0 {
			t.Errorf("%s: %v (deleted %d)", name, err, deleted)
		}
		return
	}
	if !errors.Is(err, sandboxremote.ErrRefused) || !strings.Contains(err.Error(), refused) || deleted != 1 {
		t.Errorf("%s: got %v (deleted %d), want a refusal naming %q and the box deleted", name, err, deleted, refused)
	}
}

// TestContractCarriesReportAllow pins the readback to SandHold's contract:
// the report vector has the allow list and network word the check reads.
func TestContractCarriesReportAllow(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "contract", "customer", "sandbox-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Path     string `json:"path"`
		Response Report `json:"response"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Path != "/v1/sandboxes/<id>/report" || !v.Response.AllowSet || len(v.Response.Allow) == 0 || v.Response.Network == "" || v.Response.ID == "" {
		t.Fatalf("the contract's report does not carry what the readback reads: %+v", v)
	}
	if extra := ExtraHosts(v.Response.Allow, v.Response.Allow); len(extra) != 0 {
		t.Errorf("a report is not within its own hosts: %v", extra)
	}
}

// TestExtendRereadsTheNetwork pins SH3 re-review S-B and round 4's MUST 1:
// a box made with a host list has its LIVE network read (GET
// /v1/sandboxes/{id}/network) before each extension, never its report,
// which keeps the network the box was made with. A box widened after its
// create (POST /v1/sandboxes/{id}/network/allow), given an open mode or an
// allow default, is ended with a plain reason; a read that fails (the 404
// "no network policy" included) or an answer that says nothing lets the
// extension through, so a lost read alone never ends the box; and a box
// whose delete fails is said as not ended (ErrRefused alone), with how to
// remove it.
func TestExtendRereadsTheNetwork(t *testing.T) {
	spec := sandboxremote.BoxSpec{Tier: vocab.TierInternet, TimeoutSeconds: 60, AllowHostsSet: true, AllowHosts: []string{"pypi.org", "*.github.com"}, StrictNetwork: true}
	ctx := context.Background()
	newBox := func(t *testing.T, n *netNode) *Box {
		t.Helper()
		b, err := NewBox(n.srv.URL, boxKey)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	counts := func(n *netNode) (reports, netReads, extended, deleted int) {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.reports, n.netReads, n.extended, n.deleted
	}
	set := func(n *netNode, f func(n *netNode)) {
		n.mu.Lock()
		defer n.mu.Unlock()
		f(n)
	}
	made := func(t *testing.T, n *netNode) *Box {
		t.Helper()
		b := newBox(t, n)
		if _, err := b.Create(ctx, spec); err != nil {
			t.Fatal(err)
		}
		return b
	}

	t.Run("within, then widened after the create", func(t *testing.T) {
		n := newNetNode(t)
		n.allow = []string{"pypi.org"}
		b := made(t, n)
		if _, err := b.Extend(ctx, "sb1", 300); err != nil {
			t.Fatalf("an extension within the list: %v", err)
		}
		if r, nr, e, d := counts(n); r != 1 || nr != 1 || e != 1 || d != 0 {
			t.Fatalf("reports %d, network reads %d, extensions %d, deletes %d; want 1, 1, 1, 0", r, nr, e, d)
		}
		// The node widens the box: its report still says pypi.org, only
		// the live network shows the new host.
		set(n, func(n *netNode) { n.allow = []string{"pypi.org", "evil.example.com"} })
		_, err := b.Extend(ctx, "sb1", 300)
		if !errors.Is(err, sandboxremote.ErrNetworkWider) || !errors.Is(err, sandboxremote.ErrRefused) || !strings.Contains(err.Error(), "evil.example.com") || !strings.Contains(err.Error(), "was ended") {
			t.Fatalf("a widened box: %v", err)
		}
		if r, _, e, d := counts(n); r != 1 || e != 1 || d != 1 {
			t.Fatalf("a widened box: reports %d (the report must not be the check), extensions %d, deletes %d; want 1, 1, 1", r, e, d)
		}
	})

	for _, c := range []struct {
		name string
		set  func(n *netNode)
		want string
	}{
		{"an open mode", func(n *netNode) { n.mode = NetworkOpen }, "open network"},
		{"an allow default", func(n *netNode) { n.defaultAction = "allow" }, "any host its list does not name"},
		{"a host outside the list", func(n *netNode) { n.allow = []string{"registry.npmjs.org"} }, "registry.npmjs.org"},
	} {
		t.Run("ended: "+c.name, func(t *testing.T) {
			n := newNetNode(t)
			n.allow = []string{"pypi.org"}
			b := made(t, n)
			set(n, c.set)
			_, err := b.Extend(ctx, "sb1", 300)
			if !errors.Is(err, sandboxremote.ErrNetworkWider) || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "was ended") {
				t.Fatalf("%v, want ended naming %q", err, c.want)
			}
			if _, _, e, d := counts(n); e != 0 || d != 1 {
				t.Fatalf("extensions %d, deletes %d; want 0, 1", e, d)
			}
		})
	}

	// A word this client does not know is a newer node, not a widened box:
	// the extension is refused (ErrRefused alone) and the box is kept, so it
	// runs to its stop time and its work can still be pulled.
	for _, c := range []struct {
		name string
		set  func(n *netNode)
		want string
	}{
		{"an unknown mode", func(n *netNode) { n.mode = "mostly" }, `"mostly"`},
		{"an unknown default action", func(n *netNode) { n.defaultAction = "log" }, `"log"`},
	} {
		t.Run("kept, not extended: "+c.name, func(t *testing.T) {
			n := newNetNode(t)
			n.allow = []string{"pypi.org"}
			b := made(t, n)
			set(n, c.set)
			_, err := b.Extend(ctx, "sb1", 300)
			if !errors.Is(err, sandboxremote.ErrRefused) || errors.Is(err, sandboxremote.ErrNetworkWider) ||
				!strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "update Observer") || strings.Contains(err.Error(), "was ended") {
				t.Fatalf("%v, want a refusal naming %q that does not end the box", err, c.want)
			}
			if _, _, e, d := counts(n); e != 0 || d != 0 {
				t.Fatalf("extensions %d, deletes %d; want 0, 0", e, d)
			}
		})
	}

	raw := func(s string) *string { return &s }
	for _, c := range []struct {
		name string
		set  func(n *netNode)
	}{
		{"a lost read", func(n *netNode) { n.netErr = true }},
		{"no network policy (404)", func(n *netNode) { n.noPolicy = true }},
		{"an empty answer", func(n *netNode) { n.netRaw = raw(`{}`) }},
		{"an answer that is not JSON", func(n *netNode) { n.netRaw = raw(`<html>`) }},
		{"within, allow left out", func(n *netNode) { n.netRaw = raw(`{"mode":"limited","defaultAction":"deny"}`) }},
		{"within, a narrower wildcard", func(n *netNode) { n.allow = []string{"api.github.com"} }},
	} {
		t.Run("let through: "+c.name, func(t *testing.T) {
			n := newNetNode(t)
			n.allow = []string{"pypi.org"}
			b := made(t, n)
			set(n, c.set)
			if _, err := b.Extend(ctx, "sb1", 300); err != nil {
				t.Fatalf("the extension was refused: %v", err)
			}
			// The next step reads again and still catches a widened box.
			set(n, func(n *netNode) {
				n.netErr, n.noPolicy, n.netRaw, n.allow = false, false, nil, []string{"evil.example.com"}
			})
			if _, err := b.Extend(ctx, "sb1", 300); !errors.Is(err, sandboxremote.ErrNetworkWider) {
				t.Fatalf("the next read: %v", err)
			}
			if _, nr, e, d := counts(n); nr != 2 || e != 1 || d != 1 {
				t.Fatalf("network reads %d, extensions %d, deletes %d; want 2, 1, 1", nr, e, d)
			}
		})
	}

	t.Run("the delete failed: refused, not ended", func(t *testing.T) {
		n := newNetNode(t)
		n.allow = []string{"pypi.org"}
		b := made(t, n)
		set(n, func(n *netNode) { n.allow, n.deleteErr = []string{"evil.example.com"}, true })
		_, err := b.Extend(ctx, "sb1", 300)
		if !errors.Is(err, sandboxremote.ErrRefused) || errors.Is(err, sandboxremote.ErrNetworkWider) {
			t.Fatalf("a box whose delete failed: %v, want ErrRefused and not ErrNetworkWider", err)
		}
		if msg := err.Error(); !strings.Contains(msg, "could not be ended") || !strings.Contains(msg, "sandhold rm sb1") || strings.Contains(msg, "was ended") {
			t.Fatalf("a box whose delete failed: %q", msg)
		}
		if _, _, e, _ := counts(n); e != 0 {
			t.Fatalf("a box whose delete failed was extended %d times", e)
		}
	})

	t.Run("no list, no reread", func(t *testing.T) {
		n := newNetNode(t)
		b := newBox(t, n)
		if _, err := b.Create(ctx, sandboxremote.BoxSpec{Tier: vocab.TierInternet, TimeoutSeconds: 60}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Extend(ctx, "sb1", 300); err != nil {
			t.Fatal(err)
		}
		if r, nr, e, _ := counts(n); r != 0 || nr != 0 || e != 1 {
			t.Fatalf("reports %d, network reads %d, extensions %d; want 0, 0, 1", r, nr, e)
		}
	})

	t.Run("an adopted box is told its list", func(t *testing.T) {
		n := newNetNode(t)
		n.allow = []string{"evil.example.com"}
		b := newBox(t, n)
		b.RecheckNetwork("sb1", []string{"pypi.org"})
		if _, err := b.Extend(ctx, "sb1", 300); !errors.Is(err, sandboxremote.ErrNetworkWider) {
			t.Fatalf("an adopted widened box: %v", err)
		}
	})
}

// TestLiveNetworkRules walks liveRules one row at a time.
func TestLiveNetworkRules(t *testing.T) {
	asked := []string{"pypi.org", "*.github.com"}
	for _, c := range []struct {
		name string
		n    LiveNetwork
		want liveVerdict
	}{
		{"says nothing", LiveNetwork{}, liveUnread},
		{"open mode", LiveNetwork{Mode: "OPEN", DefaultAction: "deny"}, liveWider},
		{"allow by default", LiveNetwork{Mode: "limited", DefaultAction: "Allow"}, liveWider},
		{"unknown mode", LiveNetwork{Mode: "mostly"}, liveUnknown},
		{"unknown default action", LiveNetwork{DefaultAction: "log"}, liveUnknown},
		{"hosts outside the list", LiveNetwork{Mode: "limited", DefaultAction: "deny", Allow: []string{"pypi.org", "evil.example.com"}}, liveWider},
		{"within", LiveNetwork{Mode: "limited", DefaultAction: "deny", Allow: []string{"pypi.org", "api.github.com"}}, liveWithin},
		{"within, none", LiveNetwork{Mode: "none", DefaultAction: "deny", Allow: []string{}}, liveWithin},
		{"within, allow only", LiveNetwork{Allow: []string{"pypi.org"}}, liveWithin},
	} {
		got, why := checkLiveNetwork(asked, c.n, "sb1")
		if got != c.want || (got == liveWider || got == liveUnknown) != (why != "") {
			t.Errorf("%s: verdict %d (%q), want %d", c.name, got, why, c.want)
		}
	}
}
