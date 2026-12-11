package osvdb

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// export.go reads records straight out of one ecosystem's export in a
// database directory laid out like the store (dir/osv-scalibr/<eco>/all.zip),
// for a reader that holds only that layout and no epochs file: the scan
// child, whose database directory is the store itself or the links
// LinkInto made for an isolated run. The Go symbol check (plan section 14.5
// item 3b) reads the matched advisories' records with it and writes them as
// the flat <id>.json directory govulncheck reads; no Go vulnerability
// database is built or downloaded.

// MaxExportRecords caps the records one ExportRecords call returns.
const MaxExportRecords = 4096

// ExportRecords returns the raw JSON of each id the ecosystem's export in
// dir holds (ids it does not hold, or that are not valid record ids, are
// left out), each at most MaxViewRecordBytes. A missing export is
// ErrEcosystemNotInstalled.
func ExportRecords(dir, eco string, ids []string) (map[string][]byte, error) {
	if !ValidEcosystem(eco) {
		return nil, ErrEcosystemNotInstalled
	}
	if len(ids) > MaxExportRecords {
		return nil, fmt.Errorf("osvdb.ExportRecords: %d ids, at most %d", len(ids), MaxExportRecords)
	}
	path := filepath.Join(dir, "osv-scalibr", eco, "all.zip")
	zr, err := zip.OpenReader(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrEcosystemNotInstalled
	}
	if err != nil {
		return nil, fmt.Errorf("osvdb.ExportRecords: %w", err)
	}
	defer func() { _ = zr.Close() }()
	out := map[string][]byte{}
	for _, id := range ids {
		if !ValidID(id) || out[id] != nil {
			continue
		}
		b, err := readEntry(&zr.Reader, EntryName(id))
		switch {
		case errors.Is(err, ErrRecordNotFound):
			continue
		case err != nil:
			return nil, fmt.Errorf("osvdb.ExportRecords: %w", err)
		}
		out[id] = b
	}
	return out, nil
}

// readEntry reads one entry, capped at MaxViewRecordBytes.
func readEntry(zr *zip.Reader, name string) ([]byte, error) {
	f, err := zr.Open(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrInvalid) {
		return nil, ErrRecordNotFound
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxViewRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxViewRecordBytes {
		return nil, ErrRecordTooLarge
	}
	return b, nil
}

// WriteFlatRecords writes each record as dir/<id>.json (0600), the flat
// layout govulncheck's local client reads; dir must exist. An invalid id
// is refused.
func WriteFlatRecords(dir string, recs map[string][]byte) error {
	for id, b := range recs {
		if !ValidID(id) {
			return fmt.Errorf("osvdb.WriteFlatRecords: invalid id %q", id)
		}
		if err := os.WriteFile(filepath.Join(dir, EntryName(id)), b, 0o600); err != nil {
			return fmt.Errorf("osvdb.WriteFlatRecords: %w", err)
		}
	}
	return nil
}

// ExportFile is one ecosystem's database file as the store holds it, for a
// caller that hands the file to another machine (a SandHold box, whose scan
// reads only what the daemon uploaded).
type ExportFile struct {
	Ecosystem string
	// Path is the store's SCALIBR copy of the export (the same file osv-scanner
	// reads: osv-scanner v2 opens dir/osv-scalibr/<eco>/all.zip).
	Path string
	Size int64
	// Epoch is the record of the data in it (what findings name).
	Epoch Epoch
}

// ErrExportUnusable is an export the store holds but that is not safe to hand
// on: not a regular file, empty, over MaxExportBytes, or not a zip archive.
var ErrExportUnusable = errors.New("the stored export is not a usable zip archive")

// ExportFile returns the installed export of one ecosystem after the checks a
// download got at install, run again on the file as it is now: the epoch
// record says it is installed, the file is a regular file (never a link) of a
// sane size, and its zip directory opens. A missing ecosystem is
// ErrEcosystemNotInstalled; a stored file that fails a check is
// ErrExportUnusable. It reads the zip directory only, not the records.
func (s Store) ExportFile(eco string) (ExportFile, error) {
	if !ValidEcosystem(eco) {
		return ExportFile{}, ErrEcosystemNotInstalled
	}
	eps, err := s.Epochs()
	if err != nil {
		return ExportFile{}, err
	}
	ep, ok := eps[eco]
	if !ok || !ep.Installed() {
		return ExportFile{}, ErrEcosystemNotInstalled
	}
	p := s.zipPath("osv-scalibr", eco)
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return ExportFile{}, ErrEcosystemNotInstalled
	}
	if err != nil {
		return ExportFile{}, err
	}
	if !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > MaxExportBytes {
		return ExportFile{}, ErrExportUnusable
	}
	if err := checkZip(p, -1); err != nil {
		return ExportFile{}, fmt.Errorf("%w: %w", ErrExportUnusable, err)
	}
	return ExportFile{Ecosystem: eco, Path: p, Size: fi.Size(), Epoch: ep}, nil
}
