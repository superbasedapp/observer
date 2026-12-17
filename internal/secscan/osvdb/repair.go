package osvdb

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secscan/osvrecord"
)

// repair.go keeps every installed export readable by the matcher the scan
// child runs (osvrecord): an export is checked record by record when it is
// installed or merged, and only the records the pinned reader cannot read
// as written are rewritten, with the fields and enum names it does not know
// removed. What the check found is recorded with the epoch, so a database
// that still holds unreadable records is shown as partly checked instead of
// clean. An export installed before this repair existed is repaired once
// (RepairInstalled).

// repairExport checks the export at path and, when any record needs it,
// replaces the file with one in which only those records are rewritten.
// The file is replaced by renaming a new file over it, never written in
// place, so a hard link to the old bytes (the content channel's artifact,
// an osv-scanner copy) keeps them.
func repairExport(path string) (osvrecord.Stats, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return osvrecord.Stats{}, fmt.Errorf("not a zip archive: %w", err)
	}
	rep, err := osvrecord.CheckExport(&zr.Reader)
	if err != nil || !rep.NeedsRewrite() {
		_ = zr.Close()
		return rep.Stats, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.repair")
	if err != nil {
		_ = zr.Close()
		return osvrecord.Stats{}, err
	}
	name := tmp.Name()
	entries := len(zr.File)
	err = osvrecord.WriteRepaired(&zr.Reader, rep, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	// Closed before the rename: Windows refuses to replace an open file.
	_ = zr.Close()
	if err == nil {
		err = checkZip(name, entries)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
		return osvrecord.Stats{}, fmt.Errorf("repair: %w", err)
	}
	return rep.Stats, nil
}

// setRepair records what the check of the installed export found.
func (e *Epoch) setRepair(st osvrecord.Stats) {
	e.RepairVersion = osvrecord.Version
	e.Records, e.Repaired, e.Unreadable = st.Records, st.Repaired, st.Unreadable
	e.UnreadableIDs = st.Examples
}

// unreadableComplete reports whether the epoch names every unreadable
// record of its export, so an incremental update can work out the merged
// export's count from the records it replaces alone.
func (e Epoch) unreadableComplete() bool {
	return e.RepairVersion == osvrecord.Version && e.Unreadable == len(e.UnreadableIDs)
}

// deltaRepair repairs an incremental update's replacement records in
// memory (replace is rewritten in place) and returns the entry names of the
// merged export's unreadable records, worked out from the installed
// export's; ok is false when the installed export's list is incomplete and
// the merged export must be checked whole.
func deltaRepair(cur Epoch, replace map[string][]byte, drop map[string]bool) (repaired int, unreadable []string, ok bool) {
	un := map[string]bool{}
	for _, n := range cur.UnreadableIDs {
		un[n] = true
	}
	for id, b := range replace {
		name := EntryName(id)
		delete(un, name)
		out, oc, _ := osvrecord.Repair(b)
		switch oc {
		case osvrecord.Repaired:
			replace[id] = out
			repaired++
		case osvrecord.Unreadable:
			un[name] = true
		}
	}
	for id := range drop {
		delete(un, EntryName(id))
	}
	if !cur.unreadableComplete() {
		return repaired, nil, false
	}
	for n := range un {
		unreadable = append(unreadable, n)
	}
	sort.Strings(unreadable)
	return repaired, unreadable, true
}

// RepairInstalled repairs, once, every installed export (an ecosystem's or
// an OS release's) that the current repair has not checked: one installed
// by an older Observer keeps the records the matcher drops until it is
// rewritten. It returns the epoch keys it repaired. A failure is recorded
// as the epoch's LastError and the export stays as it was. The source
// checksum of an ecosystem's epoch is kept (it says which upstream object
// the file came from); an OS release's checksum is read from the file
// again, as InstallOS does.
func (s Store) RepairInstalled(now time.Time) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	eps, err := s.Epochs()
	if err != nil {
		return nil, fmt.Errorf("osvdb.RepairInstalled: %w", err)
	}
	keys := make([]string, 0, len(eps))
	for k := range eps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var done []string
	for _, key := range keys {
		e := eps[key]
		if !e.Installed() || e.RepairVersion >= osvrecord.Version {
			continue
		}
		path, isOS, ok := s.installedPath(key)
		if !ok {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			continue
		}
		st, err := repairExport(path)
		if err == nil && !isOS && st.Repaired > 0 {
			err = s.restageScanner(path, key)
		}
		if err == nil && isOS {
			e.Size, e.CRC32C, err = fileCRC32C(path)
		}
		if err != nil {
			e.LastError = "repair: " + err.Error()
			eps[key] = e
			continue
		}
		e.setRepair(st)
		e.CheckedAt = now
		eps[key] = e
		done = append(done, key)
	}
	if err := s.writeEpochs(eps); err != nil {
		return done, fmt.Errorf("osvdb.RepairInstalled: %w", err)
	}
	return done, nil
}

// installedPath is where the export an epoch key records is installed.
func (s Store) installedPath(key string) (path string, isOS, ok bool) {
	name, isOS := strings.CutPrefix(key, "os:")
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", false, false
	}
	if isOS {
		return s.OSZipPath(OSRelease{Artifact: name}), true, true
	}
	return s.zipPath("osv-scalibr", name), false, true
}

// restageScanner puts the repaired export where osv-scanner reads it, the
// way install does.
func (s Store) restageScanner(src, eco string) error {
	scanner := s.zipPath("osv-scanner", eco)
	part, err := s.stageScanner(src, scanner)
	if err != nil {
		return fmt.Errorf("osv-scanner copy: %w", err)
	}
	if err := os.Rename(part, scanner); err != nil {
		_ = os.Remove(part)
		return fmt.Errorf("osv-scanner copy: %w", err)
	}
	return nil
}

// Unreadable maps each installed export's epoch key (an ecosystem, or
// OSEpochKey for a release) to the records it holds that the matcher
// cannot read; exports with none are left out. A scan reports an ecosystem
// matched against one of these as partly checked.
func (s Store) Unreadable() map[string]int {
	eps, err := s.Epochs()
	if err != nil {
		return nil
	}
	var out map[string]int
	for k, e := range eps {
		if e.Unreadable > 0 && e.Installed() {
			if out == nil {
				out = map[string]int{}
			}
			out[k] = e.Unreadable
		}
	}
	return out
}

// MarkRedownload marks every installed export holding unreadable records,
// or whose last scan failed its self-test (MarkSelfTestFailed), to be
// downloaded again whole at its next refresh, whatever the source says
// changed, and returns their epoch keys, sorted. The installed export
// stays in use until the new one is verified and installed (a refresh that
// fails keeps the mark, so the next one tries again).
func (s Store) MarkRedownload() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	eps, err := s.Epochs()
	if err != nil {
		return nil, fmt.Errorf("osvdb.MarkRedownload: %w", err)
	}
	var keys []string
	for k, e := range eps {
		if (e.Unreadable > 0 || e.SelfTestFailed) && e.Installed() {
			e.Redownload = true
			eps[k] = e
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	sort.Strings(keys)
	if err := s.writeEpochs(eps); err != nil {
		return nil, fmt.Errorf("osvdb.MarkRedownload: %w", err)
	}
	return keys, nil
}

// MarkSelfTestFailed records that a scan against release r's installed
// export failed its self-test, so "Download again" (MarkRedownload) fetches
// it whole. A release with no installed export is left alone.
func (s Store) MarkSelfTestFailed(r OSRelease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	eps, err := s.Epochs()
	if err != nil {
		return fmt.Errorf("osvdb.MarkSelfTestFailed: %w", err)
	}
	key := OSEpochKey(r)
	e, ok := eps[key]
	if !ok || !e.Installed() || e.SelfTestFailed {
		return nil
	}
	e.SelfTestFailed = true
	eps[key] = e
	if err := s.writeEpochs(eps); err != nil {
		return fmt.Errorf("osvdb.MarkSelfTestFailed: %w", err)
	}
	return nil
}

// OSRedownload reports whether release r's installed export is marked to
// be downloaded again (MarkRedownload).
func (s Store) OSRedownload(r OSRelease) bool {
	eps, err := s.Epochs()
	if err != nil {
		return false
	}
	return eps[OSEpochKey(r)].Redownload
}
