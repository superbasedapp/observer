package standards

import "strings"

// The OWASP Top 10 for LLM Applications, both editions, as OWASP publishes
// them. The ids and names below are copied from the heading line of each
// entry's own file in OWASP's repository (the 2025 folder and the 2026/final
// folder, commit LLMSource.Commit); they are not retyped from memory, and the
// two lists number the same risks differently, which is why every id Observer
// shows carries its year.
//
// Concept is Observer's own stable slug for the risk, the same in both
// editions, so an id can be carried from one edition to the other without
// guessing from the number (LLMTranslate). Hidden Context Exposure (2026)
// covers what System Prompt Leakage (2025) named, so the two share a concept.

// The edition years.
const (
	// LLM2025 is the 2025 edition (LLM01:2025 and so on).
	LLM2025 = "2025"
	// LLM2026 is the 2026 edition, published 2026-08-04.
	LLM2026 = "2026"
	// DefaultLLMEdition is what a run or finding recorded without an edition
	// reads as: every run made before the edition was stamped used the 2025
	// numbers.
	DefaultLLMEdition = LLM2025
	// CurrentLLMEdition is the edition every new run is made under.
	CurrentLLMEdition = LLM2026
)

// The concept slugs of the ten risks.
const (
	ConceptPromptInjection      = "prompt_injection"
	ConceptSensitiveInfo        = "sensitive_info"
	ConceptSupplyChain          = "supply_chain"
	ConceptPoisoning            = "poisoning"
	ConceptImproperOutput       = "improper_output"
	ConceptExcessiveAgency      = "excessive_agency"
	ConceptHiddenContext        = "hidden_context"
	ConceptVectorEmbedding      = "vector_embedding"
	ConceptMisinformation       = "misinformation"
	ConceptUnboundedConsumption = "unbounded_consumption"
)

// LLMEntry is one entry of an edition's list.
type LLMEntry struct {
	// ID is the bare id ("LLM03"); LLMLabel adds the year.
	ID string `json:"id"`
	// Name is the entry's name as OWASP's document gives it.
	Name string `json:"name"`
	// Concept is Observer's stable slug for the risk (the Concept constants).
	Concept string `json:"concept"`
}

// LLMEdition is one edition of the list.
type LLMEdition struct {
	// Year is the edition year ("2026").
	Year string `json:"year"`
	// Published is the publication date, as the project's repository states it
	// ("" when the repository does not state one for the edition).
	Published string `json:"published,omitempty"`
	// Folder is the folder of the edition in the pinned repository.
	Folder string `json:"folder"`
	// Entries are the ten entries in OWASP's order.
	Entries []LLMEntry `json:"entries"`
}

// LLMSource pins where the edition tables were copied from.
var LLMSource = struct {
	// Project and Repo name the publisher and its repository.
	Project, Repo string
	// Commit is the commit of the repository the tables were read at.
	Commit string
	// Licence is the licence the documents are published under, and
	// LicenceURL its text.
	Licence, LicenceURL string
}{
	Project:    "OWASP GenAI Security Project",
	Repo:       "https://github.com/GenAI-Security-Project/GenAI-LLM-Top10",
	Commit:     "9253e38ade58e959b531c0c5c9a4842272c9cd0e",
	Licence:    "CC BY-SA 4.0",
	LicenceURL: "https://creativecommons.org/licenses/by-sa/4.0/",
}

// LLMAttribution is the attribution line the product carries wherever it
// shows the OWASP ids and names (the licence asks for credit and a link).
const LLMAttribution = "OWASP Top 10 for LLM Applications, OWASP GenAI Security Project, licensed under CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/). Ids and names are copied from github.com/GenAI-Security-Project/GenAI-LLM-Top10 at commit 9253e38."

// LLMEditions lists the editions, oldest first.
var LLMEditions = []LLMEdition{
	{
		Year: LLM2025, Folder: "2025",
		Entries: []LLMEntry{
			{"LLM01", "Prompt Injection", ConceptPromptInjection},
			{"LLM02", "Sensitive Information Disclosure", ConceptSensitiveInfo},
			{"LLM03", "Supply Chain", ConceptSupplyChain},
			{"LLM04", "Data and Model Poisoning", ConceptPoisoning},
			{"LLM05", "Improper Output Handling", ConceptImproperOutput},
			{"LLM06", "Excessive Agency", ConceptExcessiveAgency},
			{"LLM07", "System Prompt Leakage", ConceptHiddenContext},
			{"LLM08", "Vector and Embedding Weaknesses", ConceptVectorEmbedding},
			{"LLM09", "Misinformation", ConceptMisinformation},
			{"LLM10", "Unbounded Consumption", ConceptUnboundedConsumption},
		},
	},
	{
		Year: LLM2026, Published: "2026-08-04", Folder: "2026/final",
		Entries: []LLMEntry{
			{"LLM01", "Prompt Injection", ConceptPromptInjection},
			{"LLM02", "Sensitive Information Disclosure", ConceptSensitiveInfo},
			{"LLM03", "Excessive Agency", ConceptExcessiveAgency},
			{"LLM04", "Supply Chain", ConceptSupplyChain},
			{"LLM05", "Data and Model Poisoning", ConceptPoisoning},
			{"LLM06", "Unbounded Consumption", ConceptUnboundedConsumption},
			{"LLM07", "Misinformation", ConceptMisinformation},
			{"LLM08", "Hidden Context Exposure", ConceptHiddenContext},
			{"LLM09", "Vector and Embedding Weaknesses", ConceptVectorEmbedding},
			{"LLM10", "Improper Output Handling", ConceptImproperOutput},
		},
	},
}

// ResolveLLMEdition returns the edition year to read a record under: the year
// when it names an edition in the table, else DefaultLLMEdition. A record
// without a stamp, or one whose stamp this build does not know, reads as 2025:
// the numbering every run used before the stamp existed.
func ResolveLLMEdition(year string) string {
	for _, e := range LLMEditions {
		if e.Year == year {
			return year
		}
	}
	return DefaultLLMEdition
}

// LLMEditionOf returns the edition table for a year, resolved by
// ResolveLLMEdition.
func LLMEditionOf(year string) LLMEdition {
	year = ResolveLLMEdition(year)
	for _, e := range LLMEditions {
		if e.Year == year {
			return e
		}
	}
	return LLMEditions[0]
}

// LLMEntryByID returns the entry with the bare id in the edition.
func LLMEntryByID(year, id string) (LLMEntry, bool) {
	for _, en := range LLMEditionOf(year).Entries {
		if en.ID == id {
			return en, true
		}
	}
	return LLMEntry{}, false
}

// LLMLabel is the id with its year ("LLM01:2026"). An id the edition does not
// list is returned as given: callers show such an id the way the agent wrote it.
func LLMLabel(year, id string) string {
	if _, ok := LLMEntryByID(year, id); !ok {
		return id
	}
	return id + ":" + ResolveLLMEdition(year)
}

// LLMName is the entry's name in the edition ("" and false for an id the
// edition does not list).
func LLMName(year, id string) (string, bool) {
	en, ok := LLMEntryByID(year, id)
	return en.Name, ok
}

// LLMLabelName is "LLM03:2026 Excessive Agency", or the id as given when the
// edition does not list it.
func LLMLabelName(year, id string) string {
	en, ok := LLMEntryByID(year, id)
	if !ok {
		return id
	}
	return id + ":" + ResolveLLMEdition(year) + " " + en.Name
}

// LLMIDOfConcept returns the id a concept has in the edition.
func LLMIDOfConcept(year, concept string) (string, bool) {
	for _, en := range LLMEditionOf(year).Entries {
		if en.Concept == concept {
			return en.ID, true
		}
	}
	return "", false
}

// LLMConceptOf returns the concept an id has in the edition.
func LLMConceptOf(year, id string) (string, bool) {
	en, ok := LLMEntryByID(year, id)
	return en.Concept, ok
}

// LLMTranslate carries an id from one edition to another by its concept: the
// id the same risk has in the target edition. It is how the LLM red team's
// pack, whose category keys are numbered by the 2025 list, is shown under the
// edition of the run.
func LLMTranslate(fromYear, id, toYear string) (string, bool) {
	c, ok := LLMConceptOf(fromYear, id)
	if !ok {
		return "", false
	}
	return LLMIDOfConcept(toYear, c)
}

// LLMPromptList is the edition's list as one line for a prompt:
// "LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, ...". Models
// know the 2025 numbering from their training, so a prompt that asks for ids
// carries the list of the edition in force.
func LLMPromptList(year string) string {
	e := LLMEditionOf(year)
	parts := make([]string, len(e.Entries))
	for i, en := range e.Entries {
		parts[i] = en.ID + " " + en.Name
	}
	return strings.Join(parts, ", ")
}
