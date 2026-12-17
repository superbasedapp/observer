package secimage

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSettleRPMWAL: a WAL-mode rpmdb.sqlite with no WAL content is set
// back to rollback mode in the copy (the RHEL 10 and Rocky 10 shape, which
// the read-only scan child could not open); one whose -wal holds content,
// a rollback-mode database and a file that is not SQLite are left as they
// are.
func TestSettleRPMWAL(t *testing.T) {
	header := func(rw byte) []byte {
		h := append([]byte{}, sqliteMagic...)
		h = append(h, 0x10, 0x00, rw, rw)
		return append(h, make([]byte, 80)...)
	}
	const db = "usr/lib/sysimage/rpm/rpmdb.sqlite"
	cases := []struct {
		name string
		file []byte
		wal  []byte
		want byte
	}{
		{"wal mode, no wal file", header(2), nil, 1},
		{"wal mode, empty wal file", header(2), []byte{}, 1},
		{"wal mode, wal holds content", header(2), []byte("frames"), 2},
		{"rollback mode", header(1), nil, 1},
		{"not sqlite", append([]byte("not a database at all"), make([]byte, 20)...), nil, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name string, b []byte) {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(db, c.file)
			have := map[string]bool{db: true}
			if c.wal != nil {
				write(db+"-wal", c.wal)
				have[db+"-wal"] = true
			}
			sink, err := NewDirSink(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			if err := settleRPMWAL(sink, have); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(db)))
			if err != nil {
				t.Fatal(err)
			}
			w18, w19 := c.want, c.want
			if c.want == 0 {
				w18, w19 = c.file[18], c.file[19]
			}
			if got[18] != w18 || got[19] != w19 {
				t.Fatalf("header bytes 18,19 = %d,%d, want %d,%d", got[18], got[19], w18, w19)
			}
			if len(got) != len(c.file) {
				t.Fatalf("file length %d, want %d", len(got), len(c.file))
			}
		})
	}
}
