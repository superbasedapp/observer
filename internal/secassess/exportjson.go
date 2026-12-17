package secassess

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess/standards"
)

// The JSON export of a checked assessment (depth plan W6b): an envelope that
// says what the file is, around the validation report and the checked model.
// The model is exactly what the page's "Copy checked model" copies today
// (Result.TM or Result.PT), after the same display redaction; it is the checked
// copy as Observer shows it, never the agent's file as written.

// ExportSchema is the schema id of the JSON envelope.
const ExportSchema = "observer.assessment-export.v1"

// exportNote is the sentence the envelope carries about what its model is.
const exportNote = "The model is the checked copy of the agent's model as Observer shows it, with recognised secrets hidden while redaction.on is true. redaction.hidden counts what hiding found while this file was made; redaction.markers counts every marker of a hidden secret the file holds, including those hidden when the copy was stored. It is not the agent's file as written."

// exportNotes are the envelope notes of a contract whose model is not an agent's:
// an LLM red team's results are Observer's own, so the note says what they are
// and that an answer is never exported. A contract not listed reads exportNote.
var exportNotes = map[Contract]string{
	ContractLLMRT: "The model is the checked copy of the results of a run superbased made itself, as shown here, with recognised secrets hidden while redaction.on is true. An attempt carries the id of its probe, never the attack text, and at most a 240-character excerpt of an answer: whole answers are not kept or exported. redaction.hidden counts what hiding found while this file was made; redaction.markers counts every marker of a hidden secret the file holds, including those hidden when the copy was stored.",
}

// ExportRedaction says whether recognised secrets were hidden in the exported
// text, and in how many places. Hidden is what hiding found while the file was
// made. Markers is every marker of a hidden secret the exported text holds,
// including those hidden when the checked copy was stored: a copy redacted as
// it was stored finds nothing more now, so Hidden alone would read as "nothing
// was hidden" beside a text full of markers.
type ExportRedaction struct {
	On      bool `json:"on"`
	Hidden  int  `json:"hidden"`
	Markers int  `json:"markers"`
}

// ExportDoc is the JSON envelope of an assessment export.
type ExportDoc struct {
	// Schema is always ExportSchema.
	Schema string `json:"schema"`
	// Note says what the model is, in Observer's words.
	Note string `json:"note"`
	// RunID is the run the model belongs to; it is left out unless it is a
	// valid run id.
	RunID string `json:"run_id,omitempty"`
	// Kind is the kind id; it is left out unless the kind table knows it.
	Kind ID `json:"kind,omitempty"`
	// Contract is the result contract the model was held to.
	Contract Contract `json:"contract,omitempty"`
	// ValidatedAt is when the model was checked (UTC); a zero time is left out.
	ValidatedAt time.Time `json:"validated_at,omitzero"`
	// Anyway is true when the model was checked before the run ended.
	Anyway bool `json:"anyway"`
	// SourceSHA identifies the agent's file that was checked; it is left out
	// unless it is one to sixteen lower-case hex characters.
	SourceSHA string `json:"source_sha,omitempty"`
	// Redaction says whether recognised secrets were hidden in the exported text.
	Redaction ExportRedaction `json:"redaction"`
	// Validation is the validation report as it was stored.
	Validation Report `json:"validation"`
	// OWASPLLMEdition is the year of the OWASP Top 10 for LLM Applications the
	// run's AI-risk ids are numbered by ("2025" for a run recorded before the
	// edition was stamped). Every id of that list in the model reads under it.
	OWASPLLMEdition string `json:"owasp_llm_edition"`
	// Standards is the run's technique view: which of the listed MITRE ATT&CK
	// or MITRE ATLAS techniques the run tried and what it found; left out for a
	// kind that has none.
	Standards *StandardsView `json:"standards,omitempty"`
	// StandardsNotices are the attribution and copyright lines the ids and names
	// of the standards in this file carry.
	StandardsNotices []string `json:"standards_notices,omitempty"`
	// StandardsLicence is the licence text MITRE publishes for the data of the
	// technique list used (its copyright line included), as the licence asks it
	// to be reproduced with a copy of the data; left out with the technique view.
	StandardsLicence string `json:"standards_licence,omitempty"`
	// Replays are the replays in a clean box of this run's findings (lane A2):
	// which finding, when, the attack and control answers Observer got, whether
	// the finding's indicator held on the attack and not the control, and how the
	// record checked out. Left out when the run has none.
	Replays []ReplayView `json:"replays,omitempty"`
	// Recording is the run's live recording (lane A3): Observer's own record of
	// the requests that reached the app's port, taken from outside the box. It
	// is present for a run of a kind that is recorded, and a run that has no
	// recording says so in it (state not_recorded), which never reads as clean.
	Recording *RecordingView `json:"recording,omitempty"`
	// SubAgents is true when the developer let the agent use its own sub-agents on
	// this run (lane A7, step 2); left out when they did not, so a file of a run
	// that never had the choice reads exactly as it did.
	SubAgents bool `json:"sub_agents,omitempty"`
	// Model is the checked model: a ThreatModelDoc, a PentestDoc or an LLMRTDoc,
	// by Contract. It is left out when the stored copy kept only the report. It
	// decodes with json.Unmarshal into the matching type.
	Model json.RawMessage `json:"model,omitempty"`
}

// RenderExportJSON writes the JSON export: the envelope, indented by two
// spaces. HTML escaping stays on, so "<", ">" and "&" in the agent's text come
// out as <, > and & and the file can be pasted into a page
// without turning into markup. res is the checked, already redacted result.
func RenderExportJSON(m ExportMeta, res Result) ([]byte, error) {
	contract := exportContract(res)
	note := MakerTextOf(m.Maker).JSONNote
	if n, ok := exportNotes[contract]; ok {
		note = n
	}
	doc := ExportDoc{
		Schema:      ExportSchema,
		Note:        note,
		Contract:    contract,
		ValidatedAt: m.ValidatedAt.UTC(),
		Anyway:      m.Anyway,
		Redaction:   ExportRedaction{On: m.RedactionOn, Hidden: m.Hidden, Markers: CountRedactionMarkers(res)},
		Validation:  res.Report,
		Standards:   m.Standards,
		Replays:     m.Replays,
		Recording:   m.Recording,
		SubAgents:   m.SubAgents,
		// A run's own edition, always: a run recorded before the stamp reads 2025.
		OWASPLLMEdition:  standards.ResolveLLMEdition(m.LLMEdition),
		StandardsNotices: standardsNotices(res, m),
		StandardsLicence: standardsLicence(m),
	}
	if ValidRunID(m.RunID) {
		doc.RunID = m.RunID
	}
	if _, ok := KindByID(string(m.Kind)); ok {
		doc.Kind = m.Kind
	}
	if validExportSHA(m.SourceSHA) {
		doc.SourceSHA = m.SourceSHA
	}
	var model any
	switch {
	case res.TM != nil:
		model = res.TM
	case res.PT != nil:
		model = res.PT
	case res.LLMRT != nil:
		model = res.LLMRT
	}
	if model != nil {
		raw, err := json.Marshal(model)
		if err != nil {
			return nil, fmt.Errorf("secassess.RenderExportJSON: the model: %w", err)
		}
		doc.Model = raw
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("secassess.RenderExportJSON: %w", err)
	}
	return out, nil
}
