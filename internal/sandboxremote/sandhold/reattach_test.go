package sandhold

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

// TestReattachIsNotOffered pins the reattach ruling for this row: no
// reattach is offered until a live check on a real node passes.
func TestReattachIsNotOffered(t *testing.T) {
	v, ok := sandboxremote.VendorFor(sandboxremote.VendorSandHold)
	if !ok {
		t.Fatal("no sandhold vendor row")
	}
	if v.Reattach || v.GuestReattach {
		t.Fatalf("sandhold offers a reattach before REM-13 is checked live: Reattach=%v GuestReattach=%v", v.Reattach, v.GuestReattach)
	}
	if _, err := (&Box{}).Reattach(context.Background(), "sbx", ""); !errors.Is(err, sandboxremote.ErrNotSupported) {
		t.Fatalf("Reattach = %v, want not supported", err)
	}
}

// TestReattachDocSaysWhy: the operator doc says reattach is held off until
// the live check instead of promising it. docs/ is private-only, so the public tree skips it.
func TestReattachDocSaysWhy(t *testing.T) {
	publictree.Skip(t, "docs/sandbox-sandhold.md")
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "sandbox-sandhold.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Reattach: built, held off until a live check (REM-13).",
		"behind the row's `GuestReattach` flag",
		"no screen offers to re-attach one",
		"## The reattach live check (REM-13)",
	} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("docs/sandbox-sandhold.md does not say %q", want)
		}
	}
	for _, never := range []string{"disconnect --local", "`--local` removes", "and deletes it rather than leaving it running"} {
		if strings.Contains(string(doc), never) {
			t.Errorf("docs/sandbox-sandhold.md still says %q", never)
		}
	}
}
