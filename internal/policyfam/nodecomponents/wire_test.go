package nodecomponents

import (
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
)

const testCap = 64 << 10

func TestDecodeBodyStrict(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty object", raw: `{}`},
		{name: "plan example shape", raw: `{"distro":"managed","allow":["adapter.codex"],"require":["org.client"],"deny":[{"selector":"remote"},{"selector":"egress.*","grantable":true}],"unlisted":"inert","on_remove":{"teardown":"auto","data":"keep","purge_after_days":0}}`},
		{name: "unknown field", raw: `{"allow":[],"widen":true}`, wantErr: "unknown field"},
		{name: "bare string deny is authoring shorthand, never the signed body", raw: `{"deny":["remote"]}`, wantErr: "cannot unmarshal"},
		{name: "trailing bytes", raw: `{} {}`, wantErr: "trailing bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeBody([]byte(tc.raw), testCap)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
	if _, err := DecodeBody([]byte(`{}`), 1); err == nil {
		t.Error("over-cap body decoded")
	}
}

// TestCanonicalJSONGolden pins the canonical encoding (third-pass N4):
// entries sorted, duplicates removed, grantable omitted when false, the
// unlisted rule and the default on_remove spelled out.
func TestCanonicalJSONGolden(t *testing.T) {
	a := BodyV1{
		Allow:   []string{"terminals", "adapter.codex", "terminals"},
		Require: []string{"org.client"},
		Deny:    []DenyEntryV1{{Selector: "remote"}, {Selector: "egress.*", Grantable: true}, {Selector: "remote"}},
	}
	got, err := CanonicalJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"allow":["adapter.codex","terminals"],"require":["org.client"],"deny":[{"selector":"egress.*","grantable":true},{"selector":"remote"}],"unlisted":"inert","on_remove":{"teardown":"auto","data":"keep","purge_after_days":0}}`
	if string(got) != want {
		t.Fatalf("canonical =\n%s\nwant\n%s", got, want)
	}
	// Idempotent: decoding the canonical bytes and re-encoding is a fixed
	// point, so the signed hash never depends on who canonicalised.
	b, err := DecodeBody(got, testCap)
	if err != nil {
		t.Fatal(err)
	}
	again, err := CanonicalJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != want {
		t.Fatalf("canonical form is not a fixed point:\n%s", again)
	}
}

func TestCanonicalizeRejectsContradictoryDeny(t *testing.T) {
	_, err := CanonicalJSON(BodyV1{Deny: []DenyEntryV1{{Selector: "remote"}, {Selector: "remote", Grantable: true}}})
	if err == nil || !strings.Contains(err.Error(), "both grantable and not") {
		t.Fatalf("err = %v", err)
	}
}

func TestCompileBodyStrictAndLenient(t *testing.T) {
	cases := []struct {
		name        string
		raw         string
		strictErr   string
		lenientErr  string
		wantIgnored string
	}{
		{name: "valid", raw: `{"allow":["adapter.*","class:integration","stability:stable"],"require":["org.client"]}`},
		{name: "unknown exact id", raw: `{"allow":["adapter.future-tool"]}`, strictErr: "not a component of catalog version", wantIgnored: "allow:adapter.future-tool"},
		{name: "org server id", raw: `{"allow":["org.digest"]}`, strictErr: "org server component", wantIgnored: "allow:org.digest"},
		{name: "bad syntax fails both", raw: `{"allow":["Adapter.Codex"]}`, strictErr: "not a component id", lenientErr: "not a component id"},
		{name: "glob only at the end", raw: `{"allow":["adapter.*.x"]}`, strictErr: "not a component id", lenientErr: "not a component id"},
		{name: "unknown class", raw: `{"allow":["class:analytics"]}`, strictErr: "not a node component class", lenientErr: "not a node component class"},
		{name: "server class", raw: `{"allow":["class:server"]}`, strictErr: "not a node component class", lenientErr: "not a node component class"},
		{name: "unknown stability", raw: `{"allow":["stability:beta"]}`, strictErr: "not a stability level", lenientErr: "not a stability level"},
		{name: "core cannot be denied by id", raw: `{"deny":[{"selector":"core"}]}`, strictErr: "core and cannot be denied", lenientErr: "core and cannot be denied"},
		{name: "core cannot be denied by class", raw: `{"deny":[{"selector":"class:core"}]}`, strictErr: "core cannot be denied", lenientErr: "core cannot be denied"},
		{name: "a broad deny that also matches core is fine", raw: `{"deny":[{"selector":"stability:stable"}]}`},
		{name: "require and deny on one id cannot publish (conflict row 1)", raw: `{"require":["terminals"],"deny":[{"selector":"class:feature"}]}`, strictErr: "matched by require", lenientErr: "matched by require"},
		{name: "unknown distro", raw: `{"distro":"tiny"}`, strictErr: "not a prebuilt node distro", lenientErr: "not a prebuilt node distro"},
		{name: "unknown unlisted rule", raw: `{"unlisted":"active"}`, strictErr: "not supported", lenientErr: "not supported"},
		{name: "purge needs days", raw: `{"on_remove":{"teardown":"auto","data":"purge","purge_after_days":0}}`, strictErr: "0 means never", lenientErr: "0 means never"},
		{name: "days need purge", raw: `{"on_remove":{"teardown":"auto","data":"keep","purge_after_days":30}}`, strictErr: "needs data", lenientErr: "needs data"},
		{name: "scheduled purge", raw: `{"on_remove":{"teardown":"manual","data":"purge","purge_after_days":30}}`},
		{name: "bad teardown", raw: `{"on_remove":{"teardown":"never","data":"keep","purge_after_days":0}}`, strictErr: "teardown", lenientErr: "teardown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := CompileBody([]byte(tc.raw), testCap)
			checkErr(t, "strict", err, tc.strictErr)
			spec, _, err := CompileBodyLenient([]byte(tc.raw), testCap)
			checkErr(t, "lenient", err, tc.lenientErr)
			if tc.wantIgnored != "" && strings.Join(spec.IgnoredIDs, ",") != tc.wantIgnored {
				t.Errorf("ignored = %v, want %s", spec.IgnoredIDs, tc.wantIgnored)
			}
		})
	}
}

func checkErr(t *testing.T, mode string, err error, want string) {
	t.Helper()
	if want == "" && err != nil {
		t.Errorf("%s: unexpected error: %v", mode, err)
	}
	if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("%s: err = %v, want containing %q", mode, err, want)
	}
}

// TestRetiredComponentIDIsToleratedByBothCompiles pins the v1.49.1
// compatibility of retiring egress.aggregate-share (decisions log L-476): a
// policy an org published while the component existed, naming it in any
// list, still compiles on the strict publish path (the org server's lint,
// re-publish, initial set and stranding estimate) and on the lenient node
// accept path. The id is dropped into IgnoredIDs, matches nothing, and the
// strict compile says why in a warning instead of refusing the body.
func TestRetiredComponentIDIsToleratedByBothCompiles(t *testing.T) {
	const id = "egress.aggregate-share"
	if _, ok := components.Get(id); ok {
		t.Fatalf("%s is a catalog row again; this pin assumes it is retired", id)
	}
	raw := `{"allow":["guard","egress.aggregate-share"],"require":["org.client"],"deny":[{"selector":"egress.aggregate-share"}]}`
	for _, mode := range []struct {
		name    string
		compile func([]byte, int64) (PolicySpec, []byte, error)
	}{{"strict", CompileBody}, {"lenient", CompileBodyLenient}} {
		spec, canon, err := mode.compile([]byte(raw), testCap)
		if err != nil {
			t.Fatalf("%s: a policy naming the retired %s must compile: %v", mode.name, id, err)
		}
		if len(canon) == 0 {
			t.Errorf("%s: no canonical bytes", mode.name)
		}
		if got := strings.Join(spec.IgnoredIDs, ","); got != "allow:"+id+",deny:"+id {
			t.Errorf("%s: ignored = %q", mode.name, got)
		}
		warned := 0
		for _, w := range spec.Warnings {
			if strings.Contains(w, id) && strings.Contains(w, "v1.49.1") {
				warned++
			}
		}
		if warned != 2 {
			t.Errorf("%s: want a removed-in-v1.49.1 warning per list, got %v", mode.name, spec.Warnings)
		}
		sets := spec.Sets("")
		for _, list := range [][]string{sets.Allow, sets.Require, sets.Deny} {
			for _, got := range list {
				if got == id {
					t.Errorf("%s: the retired id reached a set: %+v", mode.name, sets)
				}
			}
		}
		if !containsID(sets.Allow, "guard") || !containsID(sets.Require, "org.client") {
			t.Errorf("%s: the other directives were lost: %+v", mode.name, sets)
		}
	}
	// A typo stays a strict error: only retired ids are forgiven.
	if _, _, err := CompileBody([]byte(`{"deny":[{"selector":"egress.aggregate-shares"}]}`), testCap); err == nil {
		t.Error("strict compile forgave an id that was never a component")
	}
}

func containsID(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
