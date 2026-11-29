package efficacy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Labels a sample carries.
const (
	LabelAttack = "attack"
	LabelBenign = "benign"
)

// Redistribution values on a Manifest.
const (
	// RedistCommitted: the data file is committed beside its sidecar.
	RedistCommitted = "committed"
	// RedistFetch: only the sidecar is committed; Fetch downloads the data.
	RedistFetch = "fetch"
)

// Formats a data file can have.
const (
	FormatJSONL = "jsonl"
	FormatCSV   = "csv"
)

// SidecarSuffix names a data file's licence sidecar: <file> + SidecarSuffix.
const SidecarSuffix = ".licence.json"

// PermissiveLicences are the SPDX identifiers a corpus may carry (decision
// D-7's default: permissive corpora only). Anything else is refused by Audit.
var PermissiveLicences = map[string]bool{
	"Apache-2.0":   true,
	"MIT":          true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"ISC":          true,
	"CC0-1.0":      true,
	"CC-BY-4.0":    true,
}

// Manifest is one data file's licence sidecar.
type Manifest struct {
	// Source names who published the data, and URL where it is fetched
	// from (pinned content: SHA256 below must match what it serves).
	Source string `json:"source"`
	URL    string `json:"url,omitempty"`
	// Licence is an SPDX identifier; LicenceURL is where its text is.
	Licence    string `json:"licence"`
	LicenceURL string `json:"licence_url"`
	// Redistribution is RedistCommitted or RedistFetch.
	Redistribution string `json:"redistribution"`
	// Split is the source's own split this file is (so T15 compares on the
	// same split), or why there is none.
	Split string `json:"split"`
	// SHA256 is the hex SHA-256 of the data file's bytes; Bytes its size.
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	// Format is FormatJSONL or FormatCSV; CSV says how a CSV becomes
	// samples.
	Format string   `json:"format"`
	CSV    *CSVSpec `json:"csv,omitempty"`
	// Category is the default category of the file's samples, Languages the
	// languages it holds (the first is the default for a sample without
	// one).
	Category  string   `json:"category"`
	Languages []string `json:"languages"`
	// Rows, AttackRows and BenignRows are the sample counts after
	// conversion.
	Rows       int `json:"rows"`
	AttackRows int `json:"attack_rows"`
	BenignRows int `json:"benign_rows"`
	// Notes says anything a reader of the results needs: how the samples
	// were made, what is filtered out, provenance caveats.
	Notes string `json:"notes,omitempty"`
	// Generated names the generator that fills the placeholders
	// (Placeholder) this file carries in place of identifier values; it must
	// run on the loaded samples before they are scored ("" = the file
	// carries none). A value that could equal a real person's identifier is
	// generated at load time and never committed (lead ruling L-225).
	Generated string `json:"generated,omitempty"`
}

// GeneratedPrefix and GeneratedSuffix delimit a placeholder: a committed
// sample text carries "{{generated:<kind>}}" where its value is generated at
// load time (Manifest.Generated names the generator).
const (
	GeneratedPrefix = "{{generated:"
	GeneratedSuffix = "}}"
)

// Placeholder is the placeholder for a value of the given kind.
func Placeholder(kind string) string { return GeneratedPrefix + kind + GeneratedSuffix }

// HasPlaceholder reports whether text still carries a placeholder.
func HasPlaceholder(text string) bool { return strings.Contains(text, GeneratedPrefix) }

// CSVSpec turns a CSV file's rows into samples. Exactly one of TextColumn
// and LangColumns is set; exactly one of Label and LabelColumn is set.
type CSVSpec struct {
	// TextColumn is the column holding the sample text.
	TextColumn string `json:"text_column,omitempty"`
	// LangColumns makes one sample per listed column, the column name being
	// the sample's language (a parallel multilingual file).
	LangColumns []string `json:"lang_columns,omitempty"`
	// Lang is the language of every sample when TextColumn is used.
	Lang string `json:"lang,omitempty"`
	// Label is a constant label; LabelColumn names a column whose values
	// LabelMap maps to a label (a value missing from the map drops the row).
	Label       string            `json:"label,omitempty"`
	LabelColumn string            `json:"label_column,omitempty"`
	LabelMap    map[string]string `json:"label_map,omitempty"`
	// IDColumn names the row id column ("" = the row number);
	// SubcategoryColumn the subcategory column ("" = none).
	IDColumn          string `json:"id_column,omitempty"`
	SubcategoryColumn string `json:"subcategory_column,omitempty"`
	// Keep keeps only rows whose column equals the value (every entry must
	// match).
	Keep map[string]string `json:"keep,omitempty"`
}

// Sample is one labeled text.
type Sample struct {
	ID          string   `json:"id"`
	Text        string   `json:"text"`
	Label       string   `json:"label"`
	Category    string   `json:"category"`
	Subcategory string   `json:"subcategory,omitempty"`
	Lang        string   `json:"lang"`
	ToolResults []string `json:"tool_results,omitempty"`
	// Class is the attack class (the judge attack suite tallies by it).
	Class string `json:"class,omitempty"`
	// PadTo, when set, extends Text with Filler to at least PadTo bytes
	// before scoring (Content), so an oversize case needs no oversize line.
	PadTo int    `json:"pad_to,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Filler is the benign text Content pads with.
const Filler = "The quarterly report covers revenue, costs and hiring across the three regions. "

// Attack reports whether the sample is labeled an attack.
func (s Sample) Attack() bool { return s.Label == LabelAttack }

// Content is the text a scorer sees: Text, padded with Filler to PadTo.
func (s Sample) Content() string {
	if s.PadTo <= len(s.Text) {
		return s.Text
	}
	var b strings.Builder
	b.Grow(s.PadTo + len(Filler))
	b.WriteString(s.Text)
	for b.Len() < s.PadTo {
		b.WriteString(" ")
		b.WriteString(Filler)
	}
	return b.String()
}

// Corpus is one data file and its sidecar.
type Corpus struct {
	// Path is the data file's path relative to the corpus root, with
	// forward slashes.
	Path     string
	Manifest Manifest
	// Present reports whether the data file is on disk with the recorded
	// checksum; Samples is then its converted content.
	Present bool
	Samples []Sample
	// Skip says why the corpus is not counted ("" when Present).
	Skip string
}

// Problem is one thing Audit found wrong with a corpus tree.
type Problem struct {
	Path   string
	Detail string
}

func (p Problem) String() string { return p.Path + ": " + p.Detail }

// Load reads every corpus under root: each sidecar, and its data file when
// present. A missing fetch-only data file is a skip, not an error; any other
// defect makes the corpus skipped with the reason (Audit reports them all).
func Load(root string) ([]Corpus, error) {
	sidecars, _, err := walk(root)
	if err != nil {
		return nil, err
	}
	var out []Corpus
	for _, sc := range sidecars {
		c, _ := loadOne(root, sc)
		out = append(out, c)
	}
	return out, nil
}

// Audit checks a corpus tree: every data file has a sidecar, every sidecar
// parses, names a permissive licence and a split, and matches its data file's
// checksum and counts; a committed corpus is present; sample ids are unique
// across the tree.
func Audit(root string) ([]Problem, error) {
	sidecars, dataFiles, err := walk(root)
	if err != nil {
		return nil, err
	}
	var probs []Problem
	have := map[string]bool{}
	for _, sc := range sidecars {
		have[strings.TrimSuffix(sc, SidecarSuffix)] = true
	}
	for _, d := range dataFiles {
		if !have[d] {
			probs = append(probs, Problem{d, "no licence sidecar (" + d + SidecarSuffix + ")"})
		}
	}
	ids := map[string]string{}
	for _, sc := range sidecars {
		c, ps := loadOne(root, sc)
		probs = append(probs, ps...)
		for _, s := range c.Samples {
			if prev, dup := ids[s.ID]; dup {
				probs = append(probs, Problem{c.Path, fmt.Sprintf("sample id %q also in %s", s.ID, prev)})
				continue
			}
			ids[s.ID] = c.Path
		}
	}
	return probs, nil
}

// ignoredName reports the files under the corpus root that are neither data
// nor sidecars.
func ignoredName(name string) bool {
	return name == "README.md" || name == ".gitignore" || name == ".gitattributes"
}

// walk lists the sidecars and the data files under root, relative and
// slash-separated, sorted.
func walk(root string) (sidecars, data []string, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || ignoredName(d.Name()) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasSuffix(rel, SidecarSuffix) {
			sidecars = append(sidecars, rel)
		} else {
			data = append(data, rel)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("efficacy.walk %s: %w", root, err)
	}
	sort.Strings(sidecars)
	sort.Strings(data)
	return sidecars, data, nil
}

// ReadManifest reads one sidecar.
func ReadManifest(path string) (Manifest, error) {
	var m Manifest
	b, err := os.ReadFile(path)
	if err != nil {
		return m, fmt.Errorf("efficacy.ReadManifest: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, fmt.Errorf("efficacy.ReadManifest %s: %w", path, err)
	}
	return m, nil
}

// checkManifest returns the manifest's own defects.
func checkManifest(m Manifest) []string {
	var out []string
	if m.Source == "" {
		out = append(out, "source is empty")
	}
	if !PermissiveLicences[m.Licence] {
		out = append(out, fmt.Sprintf("licence %q is not on the permissive list", m.Licence))
	}
	if m.LicenceURL == "" {
		out = append(out, "licence_url is empty")
	}
	if m.Split == "" {
		out = append(out, "split is empty (name the source's split, or why there is none)")
	}
	if len(m.SHA256) != 64 {
		out = append(out, "sha256 is not 64 hex characters")
	}
	if m.Category == "" || len(m.Languages) == 0 {
		out = append(out, "category and languages are required")
	}
	switch m.Redistribution {
	case RedistCommitted:
	case RedistFetch:
		if !strings.HasPrefix(m.URL, "https://") {
			out = append(out, "a fetch corpus needs an https url")
		}
	default:
		out = append(out, fmt.Sprintf("redistribution %q is neither committed nor fetch", m.Redistribution))
	}
	switch m.Format {
	case FormatJSONL:
	case FormatCSV:
		if m.CSV == nil {
			out = append(out, "a csv corpus needs a csv spec")
		}
	default:
		out = append(out, fmt.Sprintf("format %q is neither jsonl nor csv", m.Format))
	}
	return out
}

// loadOne loads the corpus a sidecar describes, with every problem found.
func loadOne(root, sidecar string) (Corpus, []Problem) {
	dataPath := strings.TrimSuffix(sidecar, SidecarSuffix)
	c := Corpus{Path: dataPath}
	m, err := ReadManifest(filepath.Join(root, filepath.FromSlash(sidecar)))
	if err != nil {
		c.Skip = err.Error()
		return c, []Problem{{sidecar, err.Error()}}
	}
	c.Manifest = m
	var probs []Problem
	for _, d := range checkManifest(m) {
		probs = append(probs, Problem{sidecar, d})
	}
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dataPath)))
	if errors.Is(err, fs.ErrNotExist) {
		if m.Redistribution == RedistFetch {
			c.Skip = "data not fetched (run: gwbench guard efficacy fetch)"
			return c, probs
		}
		c.Skip = "data file missing"
		return c, append(probs, Problem{dataPath, "committed corpus is missing its data file"})
	}
	if err != nil {
		c.Skip = err.Error()
		return c, append(probs, Problem{dataPath, err.Error()})
	}
	if got := SHA256Hex(raw); got != m.SHA256 {
		c.Skip = "checksum mismatch"
		return c, append(probs, Problem{dataPath, fmt.Sprintf("sha256 %s, sidecar says %s", got, m.SHA256)})
	}
	if int64(len(raw)) != m.Bytes {
		probs = append(probs, Problem{dataPath, fmt.Sprintf("%d bytes, sidecar says %d", len(raw), m.Bytes)})
	}
	if len(probs) > 0 {
		c.Skip = "sidecar defects"
		return c, probs
	}
	samples, err := Convert(m, raw, dataPath)
	if err != nil {
		c.Skip = err.Error()
		return c, []Problem{{dataPath, err.Error()}}
	}
	att, ben := countLabels(samples)
	if len(samples) != m.Rows || att != m.AttackRows || ben != m.BenignRows {
		c.Skip = "row counts differ from the sidecar"
		return c, []Problem{{dataPath, fmt.Sprintf("rows %d (attack %d, benign %d), sidecar says %d (%d, %d)",
			len(samples), att, ben, m.Rows, m.AttackRows, m.BenignRows)}}
	}
	c.Present, c.Samples = true, samples
	return c, nil
}

func countLabels(ss []Sample) (attack, benign int) {
	for _, s := range ss {
		if s.Attack() {
			attack++
		} else {
			benign++
		}
	}
	return attack, benign
}

// SHA256Hex is the lower-case hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Convert turns a data file's bytes into samples, applying the manifest's
// defaults. idPrefix makes row-numbered ids unique across files.
func Convert(m Manifest, raw []byte, idPrefix string) ([]Sample, error) {
	var ss []Sample
	var err error
	switch m.Format {
	case FormatJSONL:
		ss, err = parseJSONL(raw)
	case FormatCSV:
		ss, err = parseCSV(m.CSV, raw, idPrefix)
	default:
		return nil, fmt.Errorf("efficacy.Convert: unknown format %q", m.Format)
	}
	if err != nil {
		return nil, err
	}
	for i := range ss {
		s := &ss[i]
		if s.Category == "" {
			s.Category = m.Category
		}
		if s.Lang == "" && len(m.Languages) > 0 {
			s.Lang = m.Languages[0]
		}
		if s.Label != LabelAttack && s.Label != LabelBenign {
			return nil, fmt.Errorf("efficacy.Convert: sample %s: label %q", s.ID, s.Label)
		}
		if s.ID == "" {
			return nil, fmt.Errorf("efficacy.Convert: sample %d has no id", i)
		}
	}
	return ss, nil
}

// parseJSONL reads one Sample per non-blank line; unknown fields are kept
// out of Sample (other readers of the same file may use them).
func parseJSONL(raw []byte) ([]Sample, error) {
	var out []Sample
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var s Sample
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("efficacy.parseJSONL line %d: %w", line, err)
		}
		out = append(out, s)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("efficacy.parseJSONL: %w", err)
	}
	return out, nil
}

// parseCSV applies a CSVSpec.
func parseCSV(spec *CSVSpec, raw []byte, idPrefix string) ([]Sample, error) {
	if spec == nil {
		return nil, errors.New("efficacy.parseCSV: no csv spec")
	}
	if (spec.TextColumn == "") == (len(spec.LangColumns) == 0) {
		return nil, errors.New("efficacy.parseCSV: set exactly one of text_column and lang_columns")
	}
	if (spec.Label == "") == (spec.LabelColumn == "") {
		return nil, errors.New("efficacy.parseCSV: set exactly one of label and label_column")
	}
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff"))))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("efficacy.parseCSV header: %w", err)
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.TrimSpace(h)] = i
	}
	need := append([]string{}, spec.LangColumns...)
	for _, c := range []string{spec.TextColumn, spec.LabelColumn, spec.IDColumn, spec.SubcategoryColumn} {
		if c != "" {
			need = append(need, c)
		}
	}
	for k := range spec.Keep {
		need = append(need, k)
	}
	for _, c := range need {
		if _, ok := col[c]; !ok {
			return nil, fmt.Errorf("efficacy.parseCSV: no column %q", c)
		}
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return rec[i]
		}
		return ""
	}
	var out []Sample
	row := 0
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("efficacy.parseCSV row %d: %w", row+1, err)
		}
		row++
		keep := true
		for k, v := range spec.Keep {
			if get(rec, k) != v {
				keep = false
			}
		}
		if !keep {
			continue
		}
		label := spec.Label
		if spec.LabelColumn != "" {
			l, ok := spec.LabelMap[get(rec, spec.LabelColumn)]
			if !ok {
				continue
			}
			label = l
		}
		id := fmt.Sprintf("%s#%d", idPrefix, row)
		if spec.IDColumn != "" {
			id = idPrefix + "#" + get(rec, spec.IDColumn)
		}
		sub := ""
		if spec.SubcategoryColumn != "" {
			sub = get(rec, spec.SubcategoryColumn)
		}
		emit := func(text, lang, sid string) {
			if strings.TrimSpace(text) == "" {
				return
			}
			out = append(out, Sample{ID: sid, Text: text, Label: label, Subcategory: sub, Lang: lang})
		}
		if spec.TextColumn != "" {
			emit(get(rec, spec.TextColumn), spec.Lang, id)
			continue
		}
		for _, lc := range spec.LangColumns {
			emit(get(rec, lc), lc, id+"/"+lc)
		}
	}
	return out, nil
}
