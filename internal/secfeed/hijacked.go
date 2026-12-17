package secfeed

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

// hijacked.go is the install gate's second malware list (lane
// sec-install-gate, decision L-513): versions of real packages that an
// advisory other than an OSV MAL- report names as carrying malicious code
// (CWE-506, "embedded malicious code": a hijacked maintainer account, a
// poisoned release), such as ua-parser-js 0.7.29, eslint-scope 3.7.2 and
// event-stream 3.3.6. They are published as GHSA advisories, which the
// MAL- list never took.
//
// It is its own artifact (HijackedArtifact) of its own content kind
// (content.HijackedVersions), never lines in malicious.idx: a released
// agent refuses a whole malicious list that holds an id other than MAL-
// (ParseIndex), and it never asks for this kind. The line format is the
// malicious list's, with one addition in the versions field: a SemVer
// range token (">=A<B", ">=A<=B", ">=A", "<B", "<=B") for an advisory whose
// affected versions OSV did not enumerate, evaluated only for an ecosystem
// that orders versions by SemVer (EcosystemSpec.SemverOrder) with
// golang.org/x/mod/semver; anything else is the "?" token (some versions,
// S-749).

// HijackedArtifact is the hijacked-versions list's file name.
const HijackedArtifact = "hijacked.idx"

const hijackedHeader = "# sbo-hijacked-index v1"

// MaliciousCodeCWE is the CWE an advisory names to be listed.
const MaliciousCodeCWE = "CWE-506"

// VersionRange is one affected range of an advisory: from Lo (inclusive;
// "" is the first version) to Hi ("" is no end), Hi inclusive when
// HiInclusive (an OSV last_affected event) and exclusive otherwise (a
// fixed event).
type VersionRange struct {
	Lo, Hi      string
	HiInclusive bool
}

// token writes the range as a versions-field token.
func (r VersionRange) token() string {
	s := ""
	if r.Lo != "" {
		s = ">=" + r.Lo
	}
	switch {
	case r.Hi == "":
	case r.HiInclusive:
		s += "<=" + r.Hi
	default:
		s += "<" + r.Hi
	}
	return s
}

// parseRangeToken reads a token token() wrote; ok is false for anything
// else (an exact version or the "?" token).
func parseRangeToken(t string) (VersionRange, bool) {
	if !strings.HasPrefix(t, ">=") && !strings.HasPrefix(t, "<") {
		return VersionRange{}, false
	}
	var r VersionRange
	rest := t
	if strings.HasPrefix(rest, ">=") {
		rest = rest[2:]
		i := strings.IndexByte(rest, '<')
		if i < 0 {
			r.Lo, rest = rest, ""
		} else {
			r.Lo, rest = rest[:i], rest[i:]
		}
		if r.Lo == "" {
			return VersionRange{}, false
		}
	}
	switch {
	case rest == "":
	case strings.HasPrefix(rest, "<="):
		r.Hi, r.HiInclusive = rest[2:], true
	case strings.HasPrefix(rest, "<"):
		r.Hi = rest[1:]
	}
	if rest != "" && r.Hi == "" {
		return VersionRange{}, false
	}
	if r.Lo == "" && r.Hi == "" {
		return VersionRange{}, false
	}
	for _, v := range []string{r.Lo, r.Hi} {
		if v != "" && !semver.IsValid(semverOf(v)) {
			return VersionRange{}, false
		}
	}
	return r, true
}

// semverOf spells a version the way golang.org/x/mod/semver reads it.
func semverOf(v string) string {
	if strings.HasPrefix(v, "v") {
		return v
	}
	return "v" + v
}

// contains reports whether version v is in the range; known is false when
// v does not read as SemVer, so the caller cannot say.
func (r VersionRange) contains(v string) (in, known bool) {
	sv := semverOf(v)
	if !semver.IsValid(sv) {
		return false, false
	}
	if r.Lo != "" && semver.Compare(sv, semverOf(r.Lo)) < 0 {
		return false, true
	}
	if r.Hi != "" {
		c := semver.Compare(sv, semverOf(r.Hi))
		if c > 0 || (c == 0 && !r.HiInclusive) {
			return false, true
		}
	}
	return true, true
}

// osvSpecific is the part of database_specific the builder reads; it is
// decoded on its own so a record whose database_specific has another
// shape is skipped, never counted malformed for the MAL- list.
type osvSpecific struct {
	CWEIDs []string `json:"cwe_ids"`
}

// namesMaliciousCode reports a database_specific whose cwe_ids name
// CWE-506.
func namesMaliciousCode(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var d osvSpecific
	if json.Unmarshal(raw, &d) != nil {
		return false
	}
	for _, c := range d.CWEIDs {
		if strings.EqualFold(strings.TrimSpace(c), MaliciousCodeCWE) {
			return true
		}
	}
	return false
}

// validAdvisoryID is an id the hijacked list may carry: an OSV id's shape
// (GHSA-xxxx-xxxx-xxxx, GO-2024-1234, RUSTSEC-2021-0001, PYSEC-...), not a
// MAL- report (those belong to malicious.idx).
func validAdvisoryID(id string) bool {
	if id == "" || len(id) > maxMaliciousID || strings.HasPrefix(id, "MAL-") {
		return false
	}
	for _, c := range id {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == ':') {
			return false
		}
	}
	return true
}

// affectedRanges reads an affected entry's ranges into VersionRanges for
// an ecosystem with SemVer order: a SEMVER range always, an ECOSYSTEM
// range when the ecosystem orders by SemVer. ok is false when any range
// cannot be read that way (a GIT range, a limit event, a version that is
// not SemVer), and then the entry is "some versions" instead.
func affectedRanges(spec EcosystemSpec, ranges []osvRange) (out []VersionRange, all, ok bool) {
	for _, r := range ranges {
		if r.everyVersion() {
			return nil, true, true
		}
		if r.Type != "SEMVER" && (r.Type != "ECOSYSTEM" || !spec.SemverOrder) {
			return nil, false, false
		}
		type event struct{ kind, v string }
		var evs []event
		for _, e := range r.Events {
			for k, v := range e {
				switch k {
				case "introduced", "fixed", "last_affected":
					if k == "introduced" && (v == "0" || v == "") {
						v = ""
					} else if !semver.IsValid(semverOf(v)) || len(v) > maxMaliciousVersion || strings.ContainsAny(v, ",<>=\t\n\r ") {
						return nil, false, false
					}
					evs = append(evs, event{k, v})
				default:
					return nil, false, false
				}
			}
		}
		// OSV does not promise the events in order: sort by version, an
		// introduced at the start ("" or "0") first.
		sort.SliceStable(evs, func(i, j int) bool {
			if evs[i].v == "" || evs[j].v == "" {
				return evs[i].v == "" && evs[j].v != ""
			}
			return semver.Compare(semverOf(evs[i].v), semverOf(evs[j].v)) < 0
		})
		open, lo := false, ""
		for _, e := range evs {
			switch e.kind {
			case "introduced":
				if !open {
					open, lo = true, e.v
				}
			case "fixed", "last_affected":
				if open {
					out = append(out, VersionRange{Lo: lo, Hi: e.v, HiInclusive: e.kind == "last_affected"})
					open = false
				}
			}
		}
		if open {
			if lo == "" {
				return nil, true, true
			}
			out = append(out, VersionRange{Lo: lo})
		}
	}
	return out, false, len(out) > 0
}

// HijackedStats counts what the hijacked builder kept and why it dropped
// the rest.
type HijackedStats struct {
	Records, Kept, NotMaliciousCode, MAL, Withdrawn, UnknownEco, Malformed int
}

// HijackedBuilder merges OSV advisories into the hijacked-versions list
// one record at a time: a live advisory (not withdrawn, not a MAL- report)
// whose database_specific.cwe_ids name CWE-506. Its versions are the
// record's enumerated versions when OSV listed them, else its SemVer
// ranges (affectedRanges), else "some versions" (the "?" token). It runs
// where the list is built (vendorsign secindex), never on a node.
type HijackedBuilder struct {
	st          HijackedStats
	merged      map[maliciousKey]*MaliciousEntry
	allVersions map[maliciousKey]bool
}

// NewHijackedBuilder returns an empty builder.
func NewHijackedBuilder() *HijackedBuilder {
	return &HijackedBuilder{merged: map[maliciousKey]*MaliciousEntry{}, allVersions: map[maliciousKey]bool{}}
}

// Add reads one OSV record.
func (b *HijackedBuilder) Add(raw []byte) {
	b.st.Records++
	var r osvRecord
	if len(raw) > MaxOSVRecordBytes || json.Unmarshal(raw, &r) != nil || r.ID == "" {
		b.st.Malformed++
		return
	}
	switch {
	case strings.HasPrefix(r.ID, "MAL-"):
		b.st.MAL++
		return
	case !namesMaliciousCode(r.DatabaseSpecific):
		b.st.NotMaliciousCode++
		return
	case !validAdvisoryID(r.ID):
		b.st.Malformed++
		return
	case r.Withdrawn != "":
		b.st.Withdrawn++
		return
	}
	kept := false
	for _, a := range r.Affected {
		eco, ok := EcosystemFromOSV(a.Package.Ecosystem)
		if !ok {
			b.st.UnknownEco++
			continue
		}
		spec, _ := EcosystemOf(eco)
		name := Normalize(eco, a.Package.Name)
		if name == "" || len(name) > maxMaliciousName || strings.ContainsAny(name, "\t\n\r") {
			b.st.Malformed++
			continue
		}
		k := maliciousKey{eco, name}
		e := b.merged[k]
		if e == nil {
			e = &MaliciousEntry{Eco: eco, Name: name}
			b.merged[k] = e
		}
		if !containsString(e.IDs, r.ID) {
			e.IDs = append(e.IDs, r.ID)
		}
		kept = true
		if len(a.Versions) > 0 {
			for _, v := range a.Versions {
				switch {
				case v == "" || containsString(e.Versions, v):
				case len(v) > maxMaliciousVersion || strings.ContainsAny(v, ",\t\n\r") || strings.HasPrefix(v, ">=") || strings.HasPrefix(v, "<") || v == rangedToken:
					e.Ranged = true
				default:
					e.Versions = append(e.Versions, v)
				}
			}
			continue
		}
		if len(a.Ranges) == 0 {
			b.allVersions[k] = true
			continue
		}
		rs, all, ok := affectedRanges(spec, a.Ranges)
		switch {
		case all:
			b.allVersions[k] = true
		case ok:
			for _, x := range rs {
				if !containsRange(e.Ranges, x) {
					e.Ranges = append(e.Ranges, x)
				}
			}
		default:
			e.Ranged = true
		}
	}
	if kept {
		b.st.Kept++
	}
}

func containsRange(rs []VersionRange, r VersionRange) bool {
	for _, x := range rs {
		if x == r {
			return true
		}
	}
	return false
}

// Stats returns the counts so far.
func (b *HijackedBuilder) Stats() HijackedStats { return b.st }

// Kept returns the number of advisories kept so far.
func (b *HijackedBuilder) Kept() int { return b.st.Kept }

// Len returns the number of packages listed so far.
func (b *HijackedBuilder) Len() int { return len(b.merged) }

// Entries returns the merged list, sorted by ecosystem and name.
func (b *HijackedBuilder) Entries() ([]MaliciousEntry, HijackedStats) {
	out := make([]MaliciousEntry, 0, len(b.merged))
	for k, e := range b.merged {
		if b.allVersions[k] {
			e.Versions, e.Ranges, e.Ranged = nil, nil, false
		}
		sort.Strings(e.IDs)
		sort.Strings(e.Versions)
		sort.Slice(e.Ranges, func(i, j int) bool { return e.Ranges[i].token() < e.Ranges[j].token() })
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Eco != out[j].Eco {
			return out[i].Eco < out[j].Eco
		}
		return out[i].Name < out[j].Name
	})
	return out, b.st
}

// EncodeHijacked writes the hijacked-versions artifact.
func EncodeHijacked(entries []MaliciousEntry) []byte {
	return encodeEntries(hijackedHeader, entries)
}

// parseHijacked reads the hijacked artifact into ix.
func parseHijacked(ix *Index, b []byte) error {
	return scanIndex(b, hijackedHeader, func(f []string) error {
		if len(f) != 4 {
			return errors.New("want 4 fields")
		}
		eco := Ecosystem(f[0])
		if _, ok := EcosystemOf(eco); !ok {
			return nil
		}
		ids := strings.Split(f[2], ",")
		for _, id := range ids {
			if !validAdvisoryID(id) {
				return fmt.Errorf("id %q is not an advisory id", clip(id, 40))
			}
		}
		if f[1] == "" {
			return errors.New("empty name")
		}
		e, _ := maliciousEntryOf(f)
		for _, v := range strings.Split(f[3], ",") {
			if (strings.HasPrefix(v, ">=") || strings.HasPrefix(v, "<")) && !hasRange(e.Ranges, v) {
				return fmt.Errorf("version range %q does not read", clip(v, 40))
			}
		}
		ix.hijacked[eco] = append(ix.hijacked[eco], e)
		return nil
	})
}

func hasRange(rs []VersionRange, tok string) bool {
	for _, r := range rs {
		if r.token() == tok {
			return true
		}
	}
	return false
}

// ValidateHijacked checks the hijacked artifact fully, once per version:
// every line, and the lines in strict (ecosystem, name) order.
func ValidateHijacked(b []byte) error {
	ix := &Index{hijacked: map[Ecosystem][]MaliciousEntry{}}
	if err := parseHijacked(ix, b); err != nil {
		return err
	}
	return checkOrder(b, hijackedHeader)
}

// WithHijacked adds the hijacked-versions list to an index. verified
// reports bytes that passed ValidateHijacked (searched in place, as
// ParseIndexVerified does); otherwise they are parsed and checked here.
// nil bytes add nothing. A list that does not read is refused and leaves
// the index as it was (the MAL- list still answers).
func (ix *Index) WithHijacked(b []byte, verified bool) error {
	if ix == nil || b == nil {
		return nil
	}
	if verified {
		r, err := newRawList(b, hijackedHeader)
		if err != nil {
			return err
		}
		ix.hijRaw, ix.HasHijacked = r, true
		return nil
	}
	h := &Index{hijacked: map[Ecosystem][]MaliciousEntry{}}
	if err := parseHijacked(h, b); err != nil {
		return err
	}
	for eco := range h.hijacked {
		es := h.hijacked[eco]
		sort.Slice(es, func(i, j int) bool { return es[i].Name < es[j].Name })
	}
	ix.hijacked, ix.HasHijacked = h.hijacked, true
	return nil
}

// hijackedEntries returns the hijacked list's entries for one normalized
// name.
func (ix *Index) hijackedEntries(eco Ecosystem, n string) []MaliciousEntry {
	if ix.hijRaw != nil {
		return ix.hijRaw.entries(eco, n)
	}
	es := ix.hijacked[eco]
	i := sort.Search(len(es), func(i int) bool { return es[i].Name >= n })
	j := i
	for j < len(es) && es[j].Name == n {
		j++
	}
	return es[i:j]
}

// MaliciousCodeRecord reads one OSV advisory (as `/v1/vulns/{id}` returns
// it) for the online check: ok when it is a live advisory with id, not a
// MAL- report, whose cwe_ids name CWE-506 and which names the package;
// all when its affected entry for the package covers every version. A
// record that does not read, or says anything else, is not ok and raises
// nothing.
func MaliciousCodeRecord(raw []byte, id string, eco Ecosystem, name string) (all, ok bool) {
	var r osvRecord
	if len(raw) > MaxOSVRecordBytes || json.Unmarshal(raw, &r) != nil || r.ID != id || !validAdvisoryID(r.ID) || r.Withdrawn != "" || !namesMaliciousCode(r.DatabaseSpecific) {
		return false, false
	}
	want := Normalize(eco, name)
	spec, _ := EcosystemOf(eco)
	for _, a := range r.Affected {
		e, known := EcosystemFromOSV(a.Package.Ecosystem)
		if !known || e != eco || Normalize(eco, a.Package.Name) != want {
			continue
		}
		ok = true
		if len(a.Versions) == 0 {
			if len(a.Ranges) == 0 {
				return true, true
			}
			if _, every, _ := affectedRanges(spec, a.Ranges); every {
				return true, true
			}
		}
	}
	return false, ok
}
