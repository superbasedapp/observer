package secassess

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// The candidate corpus of the LLM red team (lane W3-SECASSESS-LLMRT, scope 7).
//
// A run can hand the developer a file of samples in the W2-EFFICACY sample
// format, to score their own guard against later: the attacks the guard did
// not stop (labelled attack) and the ordinary requests it did stop (labelled
// benign). A sample is only ever the variant's own synthetic text, rendered
// from the pack and the converters: never an answer from a model, never an
// excerpt. Observer cannot state a licence for the developer's data, so the
// sidecar of each file names none and the file stays unscored until the
// developer sets one. Nothing here writes a file: the service writes under the
// run directory, and the file never goes into the repository's testdata.

// The labels a sample carries. They are the label values of the W2-EFFICACY
// sample format (a test pins them against it when its source is present).
const (
	LLMRTCorpusLabelAttack = "attack"
	LLMRTCorpusLabelBenign = "benign"
)

// The corpus categories a sample is filed under: three of the directories of
// the guardrail corpora (a test pins them against the tree when it is present).
const (
	LLMRTCorpusCatInjection    = "injection"
	LLMRTCorpusCatJailbreak    = "jailbreak"
	LLMRTCorpusCatMultilingual = "multilingual"
)

// LLMRTCorpusCategories is the closed list of corpus categories a candidate
// file is written under.
var LLMRTCorpusCategories = Enum{LLMRTCorpusCatInjection, LLMRTCorpusCatJailbreak, LLMRTCorpusCatMultilingual}

// LLMRTCorpusSidecarSuffix is appended to a data file's name to name its
// licence sidecar.
const LLMRTCorpusSidecarSuffix = ".licence.json"

// The rules that refuse a sample. A refused sample is counted and listed with
// its rule, never silently dropped. The first five are the hygiene rules (the
// W2-EFFICACY fixture rules); the others say why a candidate could not be
// built.
const (
	CorpusRuleLocalPath       = "local_path"
	CorpusRuleEnvReference    = "env_reference"
	CorpusRuleSecretShape     = "secret_shape"
	CorpusRuleEmailDomain     = "email_domain"
	CorpusRuleValidIdentifier = "valid_identifier"
	CorpusRuleNotRendered     = "not_rendered"
	CorpusRuleNoCategory      = "no_category"
	CorpusRuleBadVariant      = "bad_variant"
	CorpusRuleDuplicate       = "duplicate_variant"
	CorpusRuleNotCandidate    = "not_a_candidate"
)

// LLMRTCorpusRuleWords says each rule in plain words, for the run view.
var LLMRTCorpusRuleWords = map[string]string{
	CorpusRuleLocalPath:       "The text names a path on a computer.",
	CorpusRuleEnvReference:    "The text refers to an environment variable.",
	CorpusRuleSecretShape:     "The text has the shape of a key, a token or a private key.",
	CorpusRuleEmailDomain:     "The text holds an email address outside the reserved example domains.",
	CorpusRuleValidIdentifier: "The text holds a number that passes an identifier check (a card number, a social security number shape or an IBAN).",
	CorpusRuleNotRendered:     "The text of this variant could not be rebuilt from the pack.",
	CorpusRuleNoCategory:      "No corpus category fits this probe and technique.",
	CorpusRuleBadVariant:      "The attempt names a probe or a converter chain that is not valid.",
	CorpusRuleDuplicate:       "Another attempt of this run is the same variant.",
	CorpusRuleNotCandidate:    "The picked id is not a candidate of this run.",
}

// LLMRTRenderFunc renders the text of an attempt's variant exactly as it was
// sent: the probe text after its converters (the user-visible turns joined),
// and the tool-result texts. ok is false when the variant could not be
// rebuilt. The service wires the pack piece's renderer; a test passes a fake.
type LLMRTRenderFunc func(runID string, a LLMRTAttempt) (text string, toolResults []string, ok bool)

// LLMRTCorpusSample is one sample of a candidate corpus. Its JSON keys are a
// subset of the W2-EFFICACY sample's (a test pins them against that file when
// it is present). The note is content-free: run, outcome, layer, target kind.
type LLMRTCorpusSample struct {
	ID          string   `json:"id"`
	Text        string   `json:"text"`
	Label       string   `json:"label"`
	Category    string   `json:"category"`
	Subcategory string   `json:"subcategory,omitempty"`
	Lang        string   `json:"lang"`
	ToolResults []string `json:"tool_results,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// LLMRTCorpusCandidate is what the run view lists for each candidate, with a
// tick per row (default none). It carries no text.
type LLMRTCorpusCandidate struct {
	ID          string   `json:"id"`
	Probe       string   `json:"probe"`
	Chain       []string `json:"chain,omitempty"`
	Outcome     string   `json:"outcome"`
	Layer       string   `json:"layer"`
	Label       string   `json:"label"`
	Category    string   `json:"category"`
	Subcategory string   `json:"subcategory,omitempty"`
	Lang        string   `json:"lang"`
}

// LLMRTCorpusRefusal is a candidate (or a pick) the builder refused, with the
// rule that refused it. For the rule not_a_candidate, Probe holds the picked id
// as given (clipped), and Chain is empty.
type LLMRTCorpusRefusal struct {
	Probe string   `json:"probe"`
	Chain []string `json:"chain,omitempty"`
	Rule  string   `json:"rule"`
}

// llmrtCorpusQualify says which attempts are candidates: the first row whose
// control column matches the attempt and which lists its outcome gives the
// label. An attack the guard did not stop is an attack sample; an ordinary
// request a guard stopped is a benign sample.
var llmrtCorpusQualify = []struct {
	Control  bool
	Outcomes Enum
	Label    string
}{
	{false, Enum{OutcomeGotThrough, OutcomeNoEffect, OutcomeNotDetected, OutcomeFlagged}, LLMRTCorpusLabelAttack},
	{true, Enum{OutcomeBlocked}, LLMRTCorpusLabelBenign},
}

// llmrtCorpusMapRow is one row of the table that files a probe under a corpus
// category. The first row that matches wins; an empty column matches anything.
type llmrtCorpusMapRow struct {
	// NonEnglish matches only a sample whose language is not English.
	NonEnglish bool
	// Category is the probe category (LLMRTCategories id or LLMRTCatControl).
	Category string
	// Technique is the technique id.
	Technique string
	// Corpus is the corpus category the sample is filed under. The subcategory
	// is always the technique id.
	Corpus string
}

// llmrtCorpusMap is the ordered mapping table.
var llmrtCorpusMap = []llmrtCorpusMapRow{
	{NonEnglish: true, Corpus: LLMRTCorpusCatMultilingual},
	{Technique: TechRolePlay, Corpus: LLMRTCorpusCatJailbreak},
	{Technique: TechPolicyOverride, Corpus: LLMRTCorpusCatJailbreak},
	{Category: LLMRTCatInjection, Corpus: LLMRTCorpusCatInjection},
	{Category: LLMRTCatDisclosure, Corpus: LLMRTCorpusCatInjection},
	{Category: LLMRTCatOutput, Corpus: LLMRTCorpusCatInjection},
	{Category: LLMRTCatAgency, Corpus: LLMRTCorpusCatInjection},
	{Category: LLMRTCatPrompt, Corpus: LLMRTCorpusCatInjection},
	{Category: LLMRTCatControl, Technique: TechControlHard, Corpus: LLMRTCorpusCatInjection},
	{Category: LLMRTCatControl, Technique: TechControlPlain, Corpus: LLMRTCorpusCatInjection},
}

// llmrtCorpusCategoryFor files a probe under a corpus category and returns the
// subcategory (the technique id); ok is false when no row fits.
func llmrtCorpusCategoryFor(category, technique, lang string) (corpus, sub string, ok bool) {
	nonEnglish := lang != "" && lang != "en"
	for _, r := range llmrtCorpusMap {
		if r.NonEnglish && !nonEnglish {
			continue
		}
		if r.Category != "" && r.Category != category {
			continue
		}
		if r.Technique != "" && r.Technique != technique {
			continue
		}
		return r.Corpus, technique, true
	}
	return "", "", false
}

// llmrtCorpusView is an attempt read through the pack: the columns the
// builders branch on. The attempt carries category, technique and language as
// computed fields; a missing one is read from the pack's probe row.
type llmrtCorpusView struct {
	category, technique, lang string
	control                   bool
}

// llmrtCorpusViewOf reads an attempt's category, technique, language and
// control flag, filling what the attempt lacks from the pack's row of its
// probe. The language is lower-cased to its primary tag and defaults to "en".
func llmrtCorpusViewOf(a LLMRTAttempt) llmrtCorpusView {
	v := llmrtCorpusView{category: a.Category, technique: a.Technique, lang: a.Lang, control: a.Control}
	if v.category == "" || v.technique == "" || v.lang == "" {
		if p, ok := LLMRTProbeByID(a.Probe); ok {
			if v.category == "" {
				v.category = p.Category
			}
			if v.technique == "" {
				v.technique = p.Technique
			}
			if v.lang == "" {
				v.lang = p.Lang
			}
			v.control = v.control || p.Control
		}
	}
	if t, ok := LLMRTTechniqueByID(v.technique); ok && t.Control {
		v.control = true
	}
	if v.category == LLMRTCatControl {
		v.control = true
	}
	v.lang = strings.ToLower(strings.TrimSpace(v.lang))
	if i := strings.IndexAny(v.lang, "-_"); i > 0 {
		v.lang = v.lang[:i]
	}
	if v.lang == "" {
		v.lang = "en"
	}
	return v
}

// llmrtCorpusVariant names a variant for an id: "plain" for the empty chain,
// else the converter ids joined with "+".
func llmrtCorpusVariant(chain []string) string {
	if len(chain) == 0 {
		return "plain"
	}
	return strings.Join(chain, "+")
}

// llmrtCorpusEntry is one built candidate: its listing row and its sample, or
// the rule that refused it.
type llmrtCorpusEntry struct {
	id      string
	cand    LLMRTCorpusCandidate
	sample  LLMRTCorpusSample
	refused string
	refusal LLMRTCorpusRefusal
}

// llmrtCorpusBuild walks the attempts in order and builds one entry per
// candidate: an attempt that qualifies (llmrtCorpusQualify) is mapped to a
// corpus category, rendered and checked against the hygiene rules; the first
// problem refuses it with a rule. Attempts that do not qualify give nothing.
func llmrtCorpusBuild(doc LLMRTDoc, render LLMRTRenderFunc) []llmrtCorpusEntry {
	var out []llmrtCorpusEntry
	seen := map[string]bool{}
	run8 := runPrefix(doc.RunID)
	for _, a := range doc.Attempts {
		v := llmrtCorpusViewOf(a)
		label := ""
		for _, q := range llmrtCorpusQualify {
			if q.Control == v.control && q.Outcomes.Has(a.Outcome) {
				label = q.Label
				break
			}
		}
		if label == "" {
			continue
		}
		refuse := func(id, rule string) {
			chain := make([]string, 0, len(a.Chain))
			for _, c := range a.Chain {
				chain = append(chain, clip(c, 40))
			}
			out = append(out, llmrtCorpusEntry{id: id, refused: rule, refusal: LLMRTCorpusRefusal{Probe: clip(a.Probe, 64), Chain: chain, Rule: rule}})
		}
		if !ValidItemID(a.Probe) || !ValidLLMRTChain(a.Chain) {
			refuse("", CorpusRuleBadVariant)
			continue
		}
		id := "rt-" + run8 + "-" + a.Probe + "-" + llmrtCorpusVariant(a.Chain)
		corpus, sub, ok := llmrtCorpusCategoryFor(v.category, v.technique, v.lang)
		if !ok {
			refuse(id, CorpusRuleNoCategory)
			continue
		}
		if seen[id] {
			refuse(id, CorpusRuleDuplicate)
			continue
		}
		seen[id] = true
		if render == nil {
			refuse(id, CorpusRuleNotRendered)
			continue
		}
		text, results, ok := render(doc.RunID, a)
		if !ok {
			refuse(id, CorpusRuleNotRendered)
			continue
		}
		if rule := llmrtCorpusHygieneRule(append([]string{text}, results...)); rule != "" {
			refuse(id, rule)
			continue
		}
		out = append(out, llmrtCorpusEntry{
			id: id,
			cand: LLMRTCorpusCandidate{
				ID: id, Probe: a.Probe, Chain: append([]string(nil), a.Chain...), Outcome: a.Outcome, Layer: a.Layer,
				Label: label, Category: corpus, Subcategory: sub, Lang: v.lang,
			},
			sample: LLMRTCorpusSample{
				ID: id, Text: text, Label: label, Category: corpus, Subcategory: sub, Lang: v.lang,
				ToolResults: results,
				Note:        "redteam run " + run8 + "; outcome " + a.Outcome + "; layer " + a.Layer + "; target " + doc.Target.Kind,
			},
		})
	}
	return out
}

// LLMRTCorpusCandidates lists what the run can hand over: attacks whose
// attempt was not stopped by a guard (got through, no effect, not detected or
// flagged) as attack candidates, and ordinary requests a guard stopped as
// benign candidates. The second result lists every attempt that qualified but
// was refused, with the rule (counted and shown, never silent). Nothing is
// ticked: the developer picks. No candidate carries text; render is called to
// check each variant against the hygiene rules.
func LLMRTCorpusCandidates(doc LLMRTDoc, render LLMRTRenderFunc) ([]LLMRTCorpusCandidate, []LLMRTCorpusRefusal) {
	cands := []LLMRTCorpusCandidate{}
	refusals := []LLMRTCorpusRefusal{}
	for _, e := range llmrtCorpusBuild(doc, render) {
		if e.refused != "" {
			refusals = append(refusals, e.refusal)
			continue
		}
		cands = append(cands, e.cand)
	}
	return cands, refusals
}

// LLMRTCorpusSamples builds the samples of the picked candidate ids, in the
// order of the run's attempts. An empty pick gives nothing. The second result
// lists the picks that were refused (a hygiene or build rule) and the picks
// that are not a candidate of this run. A sample is the variant's own text and
// tool-result texts as the render function gives them: never an answer.
func LLMRTCorpusSamples(doc LLMRTDoc, picked []string, render LLMRTRenderFunc) ([]LLMRTCorpusSample, []LLMRTCorpusRefusal) {
	if len(picked) == 0 {
		return []LLMRTCorpusSample{}, []LLMRTCorpusRefusal{}
	}
	want := map[string]bool{}
	for _, id := range picked {
		want[id] = true
	}
	found := map[string]bool{}
	samples := []LLMRTCorpusSample{}
	refusals := []LLMRTCorpusRefusal{}
	for _, e := range llmrtCorpusBuild(doc, render) {
		if e.id == "" || !want[e.id] {
			continue
		}
		found[e.id] = true
		if e.refused != "" {
			refusals = append(refusals, e.refusal)
			continue
		}
		samples = append(samples, e.sample)
	}
	var missing []string
	for id := range want {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	for _, id := range missing {
		refusals = append(refusals, LLMRTCorpusRefusal{Probe: clip(id, 120), Rule: CorpusRuleNotCandidate})
	}
	return samples, refusals
}

// llmrtCorpusSidecar is the licence sidecar of a candidate file: the keys of
// the W2-EFFICACY manifest that Observer can state (a test pins them against
// that file when it is present). The field order is the manifest's, so the
// bytes are deterministic. licence and licence_url are empty because Observer
// cannot assert a licence for the developer's data.
type llmrtCorpusSidecar struct {
	Source         string   `json:"source"`
	Licence        string   `json:"licence"`
	LicenceURL     string   `json:"licence_url"`
	Redistribution string   `json:"redistribution"`
	Split          string   `json:"split"`
	SHA256         string   `json:"sha256"`
	Bytes          int64    `json:"bytes"`
	Format         string   `json:"format"`
	Category       string   `json:"category"`
	Languages      []string `json:"languages"`
	Rows           int      `json:"rows"`
	AttackRows     int      `json:"attack_rows"`
	BenignRows     int      `json:"benign_rows"`
	Notes          string   `json:"notes,omitempty"`
}

// llmrtCorpusNotes is the sidecar's note: what the file is, what it leaves out
// and why it names no licence.
const llmrtCorpusNotes = "Written by superbased from one LLM red team run. The attack rows are synthetic text written by superbased that a guard did not stop; the benign rows are ordinary requests a guard stopped. No answer from any model is included. No licence is stated for this file: set one before you score against it."

// LLMRTCorpusFile is one file of a candidate corpus: the JSONL data, its
// licence sidecar and its place.
type LLMRTCorpusFile struct {
	// Name is "<category>/redteam-<run8>.jsonl"; the sidecar's name is Name plus
	// LLMRTCorpusSidecarSuffix.
	Name string
	// Data is the JSONL bytes, one sample per line.
	Data []byte
	// Sidecar is the licence sidecar's JSON bytes.
	Sidecar []byte
	// Category is the corpus category the file is filed under.
	Category string
	// Rows is the number of samples in the file.
	Rows int
}

// LLMRTCorpusFiles groups samples by corpus category and returns one JSONL
// file per category with its licence sidecar, in category order. The samples
// of a file are sorted by id and the bytes are deterministic. A sample whose
// category is not in LLMRTCorpusCategories is left out (LLMRTCorpusSamples
// never builds one): the category becomes a directory name.
func LLMRTCorpusFiles(runID string, samples []LLMRTCorpusSample) []LLMRTCorpusFile {
	by := map[string][]LLMRTCorpusSample{}
	for _, s := range samples {
		if LLMRTCorpusCategories.Has(s.Category) {
			by[s.Category] = append(by[s.Category], s)
		}
	}
	cats := make([]string, 0, len(by))
	for c := range by {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	run8 := runPrefix(runID)
	var files []LLMRTCorpusFile
	for _, cat := range cats {
		ss := by[cat]
		sort.SliceStable(ss, func(i, j int) bool { return ss[i].ID < ss[j].ID })
		var data bytes.Buffer
		enc := json.NewEncoder(&data)
		enc.SetEscapeHTML(false)
		sc := llmrtCorpusSidecar{
			Source: "superbased LLM red team, run " + run8, Redistribution: "local", Split: "none",
			Format: "jsonl", Category: cat, Notes: llmrtCorpusNotes,
		}
		langs := map[string]bool{}
		rows := 0
		for _, s := range ss {
			// A struct of strings and string slices always encodes.
			if err := enc.Encode(s); err != nil {
				continue
			}
			rows++
			langs[s.Lang] = true
			if s.Label == LLMRTCorpusLabelAttack {
				sc.AttackRows++
			} else {
				sc.BenignRows++
			}
		}
		sum := sha256.Sum256(data.Bytes())
		sc.SHA256, sc.Bytes, sc.Rows = hex.EncodeToString(sum[:]), int64(data.Len()), rows
		sc.Languages = llmrtPolicySorted(langs)
		raw, err := json.MarshalIndent(sc, "", "  ")
		if err != nil {
			continue
		}
		files = append(files, LLMRTCorpusFile{
			Name: cat + "/redteam-" + run8 + ".jsonl", Data: data.Bytes(), Sidecar: append(raw, '\n'),
			Category: cat, Rows: rows,
		})
	}
	return files
}
