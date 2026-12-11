package sandhold

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// contract_box_test.go replays the customer contract's sandbox and exec
// answers against the launch path's wire client (Box): every call it makes
// that has a vector (sandbox-create, sandbox-create-refused, sandbox-get,
// sandbox-list, sandbox-delete, sandbox-missing, exec-stream).

// contractBox is a Box over contractNode.
func contractBox(t *testing.T, vs ...vector) *Box {
	t.Helper()
	c := contractNode(t, vs...)
	c.Key = "k"
	c.HTTP = streamHTTPClient()
	return &Box{api: c}
}

// TestContractBoxCreate: a create sends the contract's fields, reads the id,
// state, isolation, network and target, and says them in the node's words.
func TestContractBoxCreate(t *testing.T) {
	v := loadVector(t, "sandbox-create")
	b := contractBox(t, loadVector(t, "template-get"), v)
	got, err := b.Create(context.Background(), sandboxremote.BoxSpec{
		RunID: "run1", Labels: map[string]string{sandboxremote.LabelKey: "run1"},
		Template: "py-tests", TimeoutSeconds: 600, Tier: vocab.TierInternet, Isolation: vocab.ClassContainer,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != contractID || !got.Running || got.Extra["isolation"] != "shielded" || got.Extra["network"] != "limited" || got.Extra["runs_on"] != "runc" {
		t.Errorf("the create was not read as the contract gives it: %+v", got)
	}
	if got.Described != "Shielded (a hardened container on the host's kernel), network limited, runs on runc" {
		t.Errorf("described as %q", got.Described)
	}
}

// TestContractBoxCreateGotLess: a box the node says got less than asked
// (an isolation below the class, a network more open than the tier) is
// refused and deleted, never used.
func TestContractBoxCreateGotLess(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec sandboxremote.BoxSpec
		want string
	}{
		{"isolation", sandboxremote.BoxSpec{Template: "py-tests", TimeoutSeconds: 600, Labels: map[string]string{sandboxremote.LabelKey: "run1"}, Tier: vocab.TierInternet, Isolation: vocab.ClassHWVM}, "Shielded isolation, below the Vault asked for"},
		{"network", sandboxremote.BoxSpec{Template: "py-tests", TimeoutSeconds: 600, Labels: map[string]string{sandboxremote.LabelKey: "run1"}, Tier: vocab.TierNone}, "network limited, more open than the none tier allows"},
		{"proxy_only", sandboxremote.BoxSpec{Template: "py-tests", TimeoutSeconds: 600, Labels: map[string]string{sandboxremote.LabelKey: "run1"}, Tier: vocab.TierProxyOnly}, "more open than the proxy_only tier allows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := contractBox(t, loadVector(t, "template-get"), loadVector(t, "sandbox-create"), loadVector(t, "sandbox-delete"))
			_, err := b.Create(context.Background(), tc.spec)
			if !errors.Is(err, sandboxremote.ErrRefused) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "the sandbox was deleted") {
				t.Fatalf("got %v, want a refusal naming %q and the delete", err, tc.want)
			}
		})
	}
}

// TestContractBoxCreateFromProfile: a template the launch named as a
// profile (BoxSpec.FromProfile) is read before the create; the box's hosts
// are read back against the profile's derived network, and a tier that
// cannot give the profile's network is refused before any box is made (a
// configured template, above, starts as it stands).
func TestContractBoxCreateFromProfile(t *testing.T) {
	b := contractBox(t, loadVector(t, "template-get"), loadVector(t, "sandbox-create"), loadVector(t, "sandbox-report"))
	got, err := b.Create(context.Background(), sandboxremote.BoxSpec{
		RunID: "run1", Labels: map[string]string{sandboxremote.LabelKey: "run1"},
		Template: "py-tests", FromProfile: true, TimeoutSeconds: 600, Tier: vocab.TierInternet, Isolation: vocab.ClassContainer,
	})
	if err != nil || got.ID != contractID || got.ProfileNote != "" {
		t.Fatalf("a create from a profile: %+v %v", got, err)
	}
	for _, tier := range []vocab.Tier{vocab.TierNone, vocab.TierProxyOnly} {
		t.Run(string(tier), func(t *testing.T) {
			b := contractBox(t, loadVector(t, "template-get"))
			_, err := b.Create(context.Background(), sandboxremote.BoxSpec{Template: "py-tests", FromProfile: true, TimeoutSeconds: 600, Labels: map[string]string{sandboxremote.LabelKey: "run1"}, Tier: tier})
			if err == nil || errors.Is(err, sandboxremote.ErrCreateUnknown) || !strings.Contains(err.Error(), "the "+string(tier)+" network tier lets the box reach none") || !strings.Contains(err.Error(), "pypi.org") {
				t.Fatalf("got %v, want a refusal before the create naming the profile's hosts", err)
			}
		})
	}
}

// TestContractBoxCreateRefused: the node's refusal reaches the person in the
// node's own words, with its fix, and is never read as a lost create.
func TestContractBoxCreateRefused(t *testing.T) {
	v := loadVector(t, "sandbox-create-refused")
	var words struct {
		Error string `json:"error"`
		Fix   string `json:"fix"`
	}
	_ = json.Unmarshal(v.Response, &words)
	_, err := contractNode(t, v).CreateSandbox(context.Background(), CreateRequest{Isolation: "moon"})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != v.Status || ae.Msg != words.Error || ae.Fix != words.Fix {
		t.Fatalf("got %v, want the node's own words %q and fix %q", err, words.Error, words.Fix)
	}
	_, err = contractBox(t, v).Create(context.Background(), sandboxremote.BoxSpec{Tier: vocab.TierNone, Isolation: vocab.ClassContainer, TimeoutSeconds: 60})
	if err == nil || errors.Is(err, sandboxremote.ErrCreateUnknown) || !strings.Contains(err.Error(), words.Error) || !strings.Contains(err.Error(), words.Fix) {
		t.Errorf("the launch would say %v, want the node's reason and fix", err)
	}
}

// TestContractBoxCreateFull: a full node (503 with Retry-After) is "full,
// try again shortly", not a refusal: the create waits what the node asks,
// once, and tries again; still full, the launch says so in the node's words.
func TestContractBoxCreateFull(t *testing.T) {
	full := loadVector(t, "sandbox-create-full")
	var words struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(full.Response, &words)
	var waits []time.Duration
	old := fullWait
	fullWait = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	t.Cleanup(func() { fullWait = old })
	// No template, so the internet tier asks for an open network, as the
	// full vector's request does.
	spec := sandboxremote.BoxSpec{
		RunID: "run1", Labels: map[string]string{sandboxremote.LabelKey: "run1"},
		TimeoutSeconds: 600, Tier: vocab.TierInternet, Isolation: vocab.ClassContainer,
	}

	_, err := contractNode(t, full).CreateSandbox(context.Background(), CreateRequest{Isolation: "shielded", Network: &CreateNetwork{Allow: []string{"pypi.org"}, Open: true}})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 503 || ae.RetryAfter != 30*time.Second {
		t.Fatalf("got %v (%+v), want a 503 that asks for 30 s", err, ae)
	}

	got, err := contractBox(t, full, loadVector(t, "sandbox-create-open-not-granted")).Create(context.Background(), spec)
	if err != nil || got.ID != contractID || len(waits) != 1 || waits[0] != 30*time.Second {
		t.Fatalf("full then made: %+v %v, waits %v; want the box after one 30 s wait", got, err, waits)
	}

	waits = nil
	_, err = contractBox(t, full).Create(context.Background(), spec)
	if !errors.Is(err, sandboxremote.ErrFull) || errors.Is(err, sandboxremote.ErrRefused) || errors.Is(err, sandboxremote.ErrCreateUnknown) ||
		!strings.Contains(err.Error(), words.Error) || strings.Contains(err.Error(), "refused") || len(waits) != 1 {
		t.Fatalf("full twice: %v (waits %v), want ErrFull in the node's words after one wait, never a refusal", err, waits)
	}

	// A wait the launch is cancelled in ends it as full, without a second try.
	fullWait = func(context.Context, time.Duration) error { return context.Canceled }
	_, err = contractBox(t, full).Create(context.Background(), spec)
	if !errors.Is(err, sandboxremote.ErrFull) {
		t.Fatalf("cancelled wait: %v, want ErrFull", err)
	}
}

func TestContractBoxGetListDelete(t *testing.T) {
	b := contractBox(t, loadVector(t, "sandbox-get"))
	got, err := b.Get(context.Background(), contractID)
	if err != nil || got.ID != contractID || !got.Running || got.Extra["network"] != "limited" {
		t.Errorf("get: %+v %v", got, err)
	}
	_, err = contractBox(t, loadVector(t, "sandbox-missing")).Get(context.Background(), contractID)
	if !errors.Is(err, sandboxremote.ErrNotFound) || !strings.Contains(err.Error(), "sandbox not found") {
		t.Errorf("missing: %v, want ErrNotFound in the node's words", err)
	}
	list, err := contractNode(t, loadVector(t, "sandbox-list")).ListSandboxes(context.Background())
	if err != nil || len(list) != 1 || list[0].ID != contractID || list[0].Isolation != "shielded" || list[0].Where() != "runc" {
		t.Errorf("list: %+v %v", list, err)
	}
	if err := contractBox(t, loadVector(t, "sandbox-delete")).Delete(context.Background(), contractID); err != nil {
		t.Errorf("delete (%d, no body): %v", loadVector(t, "sandbox-delete").Status, err)
	}
	// A box is found by its run label: the node filters its list, and the
	// answer carries the label.
	found, err := contractBox(t, loadVector(t, "sandbox-list-by-metadata")).ListByLabel(context.Background(), sandboxremote.LabelKey, "run-7f3a")
	if err != nil || len(found) != 1 || found[0].ID != contractID {
		t.Errorf("list by label: %+v %v, want the one sandbox that carries it", found, err)
	}
	// A node from before the filter ignores it and lists everything: a
	// sandbox without the label asked for means "cannot tell", never "none".
	if _, err := contractBox(t, loadVector(t, "sandbox-list")).ListByLabel(context.Background(), sandboxremote.LabelKey, "another-run"); !errors.Is(err, sandboxremote.ErrNotSupported) {
		t.Errorf("list by label on a node that did not filter: %v, want ErrNotSupported", err)
	}
}

// TestContractBoxExecStream: a command with no stdin runs on the streamed
// exec; its output arrives as the node sent it, then its exit code.
func TestContractBoxExecStream(t *testing.T) {
	b := contractBox(t, loadVector(t, "exec-stream"))
	p, err := b.Exec(context.Background(), contractID, sandboxremote.ExecSpec{Argv: []string{"echo", "hello"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	out, _ := io.ReadAll(p)
	code, err := p.Wait(context.Background())
	if string(out) != "ok\n" || code != 0 || err != nil {
		t.Errorf("got %q exit %d %v, want the contract's output and exit 0", out, code, err)
	}
}

// TestContractBoxExtend: the keep-alive sends the contract's timeout call
// (POST /v1/sandboxes/{id}/timeout with seconds) and reads the new
// deadline; a box the node no longer has is ErrNotFound.
func TestContractBoxExtend(t *testing.T) {
	b := contractBox(t, loadVector(t, "sandbox-timeout"))
	got, err := b.Extend(context.Background(), contractID, 1200)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := time.Parse(time.RFC3339, contractTime); !got.Equal(want) {
		t.Errorf("the new deadline was read as %v, the contract gives %v", got, want)
	}
	if _, err := b.Extend(context.Background(), contractID, 0); err == nil {
		t.Error("a lifetime of 0 seconds was sent")
	}
	if _, err := b.Extend(context.Background(), "../x", 60); err == nil {
		t.Error("an id that is not a sandbox id reached the address")
	}
	missing := loadVector(t, "sandbox-missing")
	missing.Method, missing.Path = "POST", "/v1/sandboxes/<id>/timeout"
	if _, err := contractBox(t, missing).Extend(context.Background(), contractID, 60); !errors.Is(err, sandboxremote.ErrNotFound) {
		t.Errorf("a missing box's keep-alive: %v, want ErrNotFound", err)
	}
}
