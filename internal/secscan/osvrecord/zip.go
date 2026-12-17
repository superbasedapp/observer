package osvrecord

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// MaxRecordBytes caps one record read out of an export. The largest OSV
// records are a few hundred KB; a larger entry is counted unreadable and
// kept as it is.
const MaxRecordBytes = 16 << 20

// MaxExamples caps Stats.Examples.
const MaxExamples = 20

// Stats is what a check of an export found.
type Stats struct {
	// Records counts the record entries (names ending in .json, as the
	// reader loads).
	Records int `json:"records"`
	// Repaired counts the records the reader could not read as written and
	// can once repaired.
	Repaired int `json:"repaired"`
	// Unreadable counts the records the reader cannot read even repaired.
	Unreadable int `json:"unreadable"`
	// Examples are up to MaxExamples entry names of unreadable records, in
	// name order.
	Examples []string `json:"examples,omitempty"`
}

// Report is CheckExport's answer: the stats and which entries a rewrite
// would repair.
type Report struct {
	Stats
	repair map[int]bool
}

// NeedsRewrite reports whether any record needs repair.
func (r Report) NeedsRewrite() bool { return len(r.repair) > 0 }

// isRecord: the reader loads every entry whose name ends in .json.
func isRecord(f *zip.File) bool { return strings.HasSuffix(f.Name, ".json") }

// CheckExport checks every record of the export with the pinned reader,
// in parallel, holding at most one record per worker in memory. An entry
// that cannot be decompressed (a corrupt archive) is an error.
func CheckExport(zr *zip.Reader) (Report, error) {
	rep := Report{repair: map[int]bool{}}
	if zr == nil {
		return rep, errors.New("osvrecord.CheckExport: no export")
	}
	type result struct {
		i       int
		outcome Outcome
		err     error
	}
	jobs := make(chan int)
	results := make(chan result)
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				oc, err := checkEntry(zr.File[i])
				results <- result{i: i, outcome: oc, err: err}
			}
		}()
	}
	go func() {
		for i, f := range zr.File {
			if isRecord(f) {
				jobs <- i
			}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	var firstErr error
	for r := range results {
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		rep.Records++
		switch r.outcome {
		case Repaired:
			rep.Repaired++
			rep.repair[r.i] = true
		case Unreadable:
			rep.Unreadable++
			rep.Examples = append(rep.Examples, zr.File[r.i].Name)
		}
	}
	if firstErr != nil {
		return Report{}, fmt.Errorf("osvrecord.CheckExport: %w", firstErr)
	}
	sort.Strings(rep.Examples)
	if len(rep.Examples) > MaxExamples {
		rep.Examples = rep.Examples[:MaxExamples]
	}
	return rep, nil
}

// checkEntry reads one entry and classifies it.
func checkEntry(f *zip.File) (Outcome, error) {
	if f.UncompressedSize64 > MaxRecordBytes {
		return Unreadable, nil
	}
	b, err := readEntry(f)
	if err != nil {
		return Unreadable, err
	}
	_, oc, _ := Repair(b)
	return oc, nil
}

func readEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, MaxRecordBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name, err)
	}
	return b, nil
}

// WriteRepaired writes to w the export with the records rep found
// repairable rewritten and every other entry copied raw (zip.Writer.Copy:
// no decompression, the same bytes), in the export's order. It reads only
// the entries it rewrites.
func WriteRepaired(zr *zip.Reader, rep Report, w io.Writer) error {
	zw := zip.NewWriter(w)
	for i, f := range zr.File {
		if !rep.repair[i] {
			if err := zw.Copy(f); err != nil {
				return fmt.Errorf("osvrecord.WriteRepaired: copy %s: %w", f.Name, err)
			}
			continue
		}
		b, err := readEntry(f)
		if err != nil {
			return fmt.Errorf("osvrecord.WriteRepaired: %w", err)
		}
		out, oc, err := Repair(b)
		if oc != Repaired {
			return fmt.Errorf("osvrecord.WriteRepaired: %s no longer repairs: %w", f.Name, err)
		}
		hdr := &zip.FileHeader{Name: f.Name, Method: zip.Deflate, Modified: f.Modified}
		ew, err := zw.CreateHeader(hdr)
		if err != nil {
			return fmt.Errorf("osvrecord.WriteRepaired: %w", err)
		}
		if _, err := ew.Write(out); err != nil {
			return fmt.Errorf("osvrecord.WriteRepaired: %w", err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("osvrecord.WriteRepaired: %w", err)
	}
	return nil
}
