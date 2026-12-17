package secimage

import (
	"bytes"
	"io"
	"os"
	"path"
)

// An rpm SQLite database (rpm 4.16 and later; RHEL 10 and Rocky 10 ship
// one in usr/lib/sysimage/rpm) is in WAL mode: bytes 18 and 19 of its
// header are 2. SQLite opens such a file only where it can create the
// -shm file beside it, and the scan child reads the run's copy from a
// read-only view, so every package in it read "could not be read". A WAL
// database with no WAL content holds everything in the main file, and
// setting those two bytes to 1 (rollback journal) is the state
// `PRAGMA journal_mode=DELETE` leaves after a checkpoint: the child can
// then read it read-only. This runs on the run's own copy, as plain bytes
// (the parent never opens the file with SQLite); a copy whose -wal holds
// content is left as it is and reads "not scanned", never clean.

// sqliteMagic opens every SQLite database file.
var sqliteMagic = []byte("SQLite format 3\x00")

// patcher is a Sink that can overwrite bytes of a file it wrote in place
// (DirSink).
type patcher interface {
	Patch(name string, off int64, b []byte) error
}

// Patch implements patcher: it overwrites len(b) bytes at off in an
// extracted file.
func (s *DirSink) Patch(name string, off int64, b []byte) error {
	f, err := s.root.OpenFile(osName(name), os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(b, off); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// settleRPMWAL sets each extracted rpmdb.sqlite in WAL mode with no WAL
// content back to rollback mode, in the copy only.
func settleRPMWAL(dst Sink, have map[string]bool) error {
	p, ok := dst.(patcher)
	if !ok {
		return nil
	}
	for _, d := range rpmDirs {
		db := path.Join(d, "rpmdb.sqlite")
		if !have[db] || !walMode(dst, db) || nonEmpty(dst, db+"-wal") {
			continue
		}
		if err := p.Patch(db, 18, []byte{1, 1}); err != nil {
			return refuse(ReasonOutputFailed, "%s: %v", db, err)
		}
	}
	return nil
}

// walMode reports whether an extracted file is a SQLite database whose
// header says WAL mode (read and write versions both 2).
func walMode(dst Sink, name string) bool {
	f, err := dst.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	h := make([]byte, 20)
	if _, err := io.ReadFull(f, h); err != nil {
		return false
	}
	return bytes.HasPrefix(h, sqliteMagic) && h[18] == 2 && h[19] == 2
}

// nonEmpty reports whether an extracted file exists and holds a byte.
func nonEmpty(dst Sink, name string) bool {
	f, err := dst.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	n, _ := f.Read(make([]byte, 1))
	return n > 0
}
