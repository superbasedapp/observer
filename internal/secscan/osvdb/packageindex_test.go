package osvdb

import (
	"errors"
	"fmt"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
)

// TestPackageLookupSaysCut: a package with more advisory records than one
// lookup returns gets the first MaxPackageIDs ids and
// secdepdetail.ErrTooManyAdvisories, so no caller reads the cut list as
// every advisory; a package within the cap gets all of its ids and no error.
func TestPackageLookupSaysCut(t *testing.T) {
	s := installedStore(t, "PyPI")
	entries := map[string]string{
		"GHSA-few1-aaaa-aaaa.json": `{"id":"GHSA-few1-aaaa-aaaa","affected":[{"package":{"ecosystem":"PyPI","name":"few"}}]}`,
	}
	for i := 0; i <= MaxPackageIDs; i++ {
		id := fmt.Sprintf("PYSEC-2020-%04d", i)
		entries[id+".json"] = fmt.Sprintf(`{"id":%q,"affected":[{"package":{"ecosystem":"PyPI","name":"tensorflow"}}]}`, id)
	}
	writeExport(t, s, "PyPI", entries)
	lookup := PackageLookup(s.Dir())

	ids, err := lookup("PyPI", "tensorflow")
	if !errors.Is(err, secdepdetail.ErrTooManyAdvisories) || len(ids) != MaxPackageIDs {
		t.Fatalf("over the cap: %d ids, err %v; want %d ids and ErrTooManyAdvisories", len(ids), err, MaxPackageIDs)
	}
	if ids, err := lookup("PyPI", "few"); err != nil || len(ids) != 1 {
		t.Fatalf("within the cap: %v %v", ids, err)
	}
}
