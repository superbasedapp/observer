package db

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestSeedablePathOnlyPlainTempFiles pins the paths a test seeder is ever
// offered: plain file paths under os.TempDir(), nothing else.
func TestSeedablePathOnlyPlainTempFiles(t *testing.T) {
	tmp := t.TempDir()
	home, err := os.UserHomeDir()
	if err != nil {
		home = filepath.Join(string(filepath.Separator), "home", "x")
	}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{filepath.Join(tmp, "a.db"), true},
		{filepath.Join(tmp, "sub", "b.db"), true},
		{"", false},
		{":memory:", false},
		{"file:" + filepath.Join(tmp, "a.db"), false},
		{filepath.Join(tmp, "a.db") + "?mode=ro", false},
		{os.TempDir(), false},
		{filepath.Join(home, ".observer", "observer.db"), false},
	} {
		if got := seedablePath(tc.path); got != tc.want {
			t.Errorf("seedablePath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

// TestOpenOffersFreshTempPathsToTheSeeder: Open hands a temp path to the
// installed seeder before opening it, and stops once it is uninstalled.
func TestOpenOffersFreshTempPathsToTheSeeder(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var offered []string
	SetTestFreshSeeder(func(p string) {
		if filepath.Dir(filepath.Dir(p)) == filepath.Dir(dir) {
			mu.Lock()
			offered = append(offered, p)
			mu.Unlock()
		}
	})
	t.Cleanup(func() { SetTestFreshSeeder(nil) })

	path := filepath.Join(dir, "seeded.db")
	d, err := Open(context.Background(), Options{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	if len(offered) != 1 || offered[0] != path {
		t.Fatalf("offered %v, want [%s]", offered, path)
	}

	SetTestFreshSeeder(nil)
	d, err = Open(context.Background(), Options{Path: filepath.Join(t.TempDir(), "plain.db")})
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	if len(offered) != 1 {
		t.Fatalf("an uninstalled seeder was still offered %v", offered[1:])
	}
}
