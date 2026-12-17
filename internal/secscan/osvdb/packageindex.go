package osvdb

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
)

// packageindex.go answers "which advisories name this package?" from the
// installed export, for "Try this upgrade" and the finding drawer's
// suggested version (the version that clears every known advisory of the
// package) and for the trial's check of what an upgrade brings in. It reads
// the local store only; there is no network path.
//
// The index is built once per export file (it is dropped with the cached
// directory when a refresh renames a new export in) from the records that
// are advisories: malware records (MAL-) and withdrawn records are left out.
// Malware in a package an upgrade brings in is the scanner's own finding
// on the next scan.

// MaxPackageIDs caps the record ids returned for one package.
const MaxPackageIDs = 200

// ErrTooManyPackageIDs is PackageIDs' answer, with the first MaxPackageIDs
// ids, when the export holds more advisory records of the package: an
// answer built from them is not checked against the rest.
var ErrTooManyPackageIDs = errors.New("osvdb: more advisory records of the package than one lookup returns")

// PackageIDs returns the ids of the installed export's advisory records
// that name the package (names compared as the ecosystem compares them,
// PEP 503 for PyPI), sorted: ErrEcosystemNotInstalled when the store holds
// no verified export for the ecosystem, and the first MaxPackageIDs with
// ErrTooManyPackageIDs when it holds more. OS ecosystems are not indexed.
func (rr *RecordReader) PackageIDs(eco, name string) ([]string, error) {
	if !ValidEcosystem(eco) {
		return nil, ErrEcosystemNotInstalled
	}
	if _, ok := osReleaseForEcosystem(eco); ok {
		return nil, ErrEcosystemNotInstalled
	}
	installed, err := rr.store.Installed()
	if err != nil {
		return nil, fmt.Errorf("osvdb.PackageIDs: %w", err)
	}
	if _, ok := installed[eco]; !ok {
		return nil, ErrEcosystemNotInstalled
	}
	path := rr.store.zipPath("osv-scalibr", eco)
	if _, err := rr.export(eco, path); err != nil {
		return nil, err
	}
	rr.mu.Lock()
	defer rr.mu.Unlock()
	c, ok := rr.zips[eco]
	if !ok {
		return nil, ErrEcosystemNotInstalled
	}
	if c.names == nil {
		names, err := buildPackageIndex(c, eco, path)
		if err != nil {
			return nil, fmt.Errorf("osvdb.PackageIDs: %w", err)
		}
		c.names = names
	}
	ids := c.names[secdepdetail.NormalizeName(eco, name)]
	if len(ids) > MaxPackageIDs {
		return append([]string(nil), ids[:MaxPackageIDs]...), ErrTooManyPackageIDs
	}
	return append([]string(nil), ids...), nil
}

// indexRecord is the part of a record the index reads.
type indexRecord struct {
	ID        string `json:"id"`
	Withdrawn string `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"affected"`
}

// buildPackageIndex reads every advisory record of the export once,
// through one handle (closed before it returns).
func buildPackageIndex(c *cachedExport, eco, path string) (map[string][]string, error) {
	h, err := os.Open(path) //nolint:gosec // G304: the store's own export path; eco passed ValidEcosystem and Installed.
	if err != nil {
		return nil, err
	}
	if c.ra != nil {
		c.ra.setHandle(h)
		defer c.ra.setHandle(nil)
	}
	defer func() { _ = h.Close() }()
	out := map[string][]string{}
	for _, f := range c.r.File {
		if strings.HasPrefix(f.Name, "MAL-") || !strings.HasSuffix(f.Name, ".json") || f.UncompressedSize64 > MaxViewRecordBytes {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(rc, MaxViewRecordBytes+1))
		_ = rc.Close()
		if err != nil {
			continue
		}
		var r indexRecord
		if json.Unmarshal(b, &r) != nil || r.ID == "" || r.Withdrawn != "" || !ValidID(r.ID) {
			continue
		}
		seen := map[string]bool{}
		for _, a := range r.Affected {
			if a.Package.Name == "" || (a.Package.Ecosystem != "" && a.Package.Ecosystem != eco) {
				continue
			}
			n := secdepdetail.NormalizeName(eco, a.Package.Name)
			if !seen[n] {
				seen[n] = true
				out[n] = append(out[n], r.ID)
			}
		}
	}
	for n := range out {
		sort.Strings(out[n])
	}
	return out, nil
}
