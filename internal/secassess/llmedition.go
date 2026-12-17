package secassess

import (
	"github.com/marmutapp/superbased-observer/internal/secassess/standards"
)

// The OWASP Top 10 for LLM Applications changed its numbering between the 2025
// and the 2026 edition, so an id such as LLM03 names a different risk in each.
// Every run is stamped with the edition it was made under (secassesssvc.Run's
// OWASPLLMEdition; absent reads as 2025), and every id the module shows or
// exports carries its year. This file is the seam between the module's types
// and the standards package's tables: what the model answer carries so the page
// can name a category, how the Observer-run LLM red team's pack keys are shown
// under a run's edition, and how an earlier threat model is read next to a
// later one made under another edition.

// LLMEntryView is one entry of an edition's list as the page shows it.
type LLMEntryView struct {
	// ID is the bare id ("LLM03").
	ID string `json:"id"`
	// Label is the id with its year ("LLM03:2026"): the form every surface shows.
	Label string `json:"label"`
	// Name is OWASP's name for the entry in that edition.
	Name string `json:"name"`
}

// LLMEditionView is the edition a run reads under, with the source and the
// attribution line the licence asks for.
type LLMEditionView struct {
	// Edition is the year ("2025", "2026").
	Edition string `json:"edition"`
	// Published is the edition's publication date as the source states it.
	Published string `json:"published,omitempty"`
	// Source names the pinned repository and commit the table was copied from.
	Source string `json:"source"`
	// Attribution is the licence attribution line.
	Attribution string         `json:"attribution"`
	Entries     []LLMEntryView `json:"entries"`
}

// LLMEditionViewOf builds the view of an edition year (an absent or unknown
// year reads as 2025).
func LLMEditionViewOf(year string) LLMEditionView {
	e := standards.LLMEditionOf(year)
	v := LLMEditionView{
		Edition:     e.Year,
		Published:   e.Published,
		Source:      standards.LLMSource.Repo + " at commit " + standards.LLMSource.Commit,
		Attribution: standards.LLMAttribution,
		Entries:     make([]LLMEntryView, 0, len(e.Entries)),
	}
	for _, en := range e.Entries {
		v.Entries = append(v.Entries, LLMEntryView{ID: en.ID, Label: standards.LLMLabel(e.Year, en.ID), Name: en.Name})
	}
	return v
}

// ModelVocabFor is ModelVocab with the OWASP LLM list of the run's edition, so
// the page can show "LLM03:2026 Excessive Agency" for a category the agent wrote
// as LLM03.
func ModelVocabFor(edition string) ModelVocabulary {
	v := ModelVocab()
	ed := LLMEditionViewOf(edition)
	v.OWASPLLM = &ed
	return v
}

// LLMRTCategoryLabel is the label of an LLM red team category under an
// edition: the pack key's risk by its id in that edition, with the year
// ("LLM05" under 2026 reads "LLM10:2026"). A key the pack does not know, or one
// whose risk the edition does not list, is returned as it is.
//
// The pack's own keys (LLMRTCategories, the probe ids, the stored results) are
// numbered by the 2025 list and stay as they are: they are an identity, not a
// label, and renumbering them would move every stored probe id and every
// comparison between runs.
func LLMRTCategoryLabel(key, edition string) string {
	c, ok := LLMRTCategoryByID(key)
	if !ok {
		return key
	}
	id, ok := standards.LLMIDOfConcept(edition, c.Concept)
	if !ok {
		return key
	}
	return standards.LLMLabel(edition, id)
}

// LLMRTCategoryLabels maps every pack category key to its label under the
// edition.
func LLMRTCategoryLabels(edition string) map[string]string {
	out := make(map[string]string, len(LLMRTCategories))
	for _, c := range LLMRTCategories {
		out[c.ID] = LLMRTCategoryLabel(c.ID, edition)
	}
	return out
}

// RetagLLMThreats returns a copy of a threat model whose OWASP LLM threats are
// numbered by the edition `to` instead of `from`, carried by the risk each
// category names. A threat model made under one edition and compared with one
// made under another would otherwise match LLM03 with LLM03 although they are
// different risks. A category the target edition has no counterpart for is left
// as written. The model itself is not changed; a nil model or equal editions
// return the model as given.
func RetagLLMThreats(tm *ThreatModelDoc, from, to string) *ThreatModelDoc {
	if tm == nil || standards.ResolveLLMEdition(from) == standards.ResolveLLMEdition(to) {
		return tm
	}
	out := *tm
	out.Threats = append([]Threat(nil), tm.Threats...)
	for i, t := range out.Threats {
		if t.Framework != FrameworkOWASPLLM {
			continue
		}
		if id, ok := standards.LLMTranslate(from, t.Category, to); ok {
			out.Threats[i].Category = id
		}
	}
	return &out
}
