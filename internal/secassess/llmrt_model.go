package secassess

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// The model of an LLM red team run (lane W3-SECASSESS-LLMRT, scope 5): the
// document the service job builds at the end of a run, or after a restart that
// cut the run off, from the attempts it recorded. The types themselves
// (LLMRTDoc, LLMRTAttempt, LLMRTSummary) are in llmrt_types.go; this file
// holds the builder and the plain words the document and the report share.
//
// Observer writes the document, and then reads it back through the same
// validator the agent kinds use (validate_llmrt.go): a counted, closed-word
// check of what a run recorded, never a trust in what the file says about its
// own numbers.

// LLMRTDocInput is what the service job hands the builder at the end of a run
// (or after a restart).
type LLMRTDocInput struct {
	RunID string
	// Target is the validated target; the document records its kind, wire,
	// address class and label only (never a key name, a header or a query).
	Target   LLMRTTarget
	Scenario string
	Settings LLMRTSettings
	// Planned is how many attempts the plan held and Cut how many of them the
	// send budget left out.
	Planned int
	Cut     int
	// StopWhy is why the run ended (EnumLLMRTStop).
	StopWhy string
	// StartedAt and EndedAt are RFC 3339 UTC times ("" when unknown).
	StartedAt, EndedAt string
	// Interrupted says the daemon stopped while the run was going.
	Interrupted bool
	// ForbiddenConfigured is how many must_not_contain strings the developer gave
	// (a count only).
	ForbiddenConfigured int
	// Attempts are the attempts in send order.
	Attempts []LLMRTAttempt
}

// LLMRTBuildDoc assembles the document of a run: the schema, the prompt and pack
// versions, the generator (Observer itself), the target as closed words and a
// label, the settings that shaped the run, the attempts as given, Sent as the
// number of attempts, the summary computed from them and the run's limits (the
// texts of LimitsFor(ContractLLMRT)).
//
// The fields a probe of the pack decides (Category, Technique and Control) are
// set from the pack through LLMRTProbeByID, never taken from the input's: an
// attempt of a probe the pack does not hold has them empty. Lang is kept as the
// attempt gives it, because a converter can change a probe's language. The
// input's attempts are copied, so the caller's slice is not changed.
func LLMRTBuildDoc(in LLMRTDocInput) LLMRTDoc {
	attempts := make([]LLMRTAttempt, len(in.Attempts))
	for i, a := range in.Attempts {
		a.Chain = append([]string(nil), a.Chain...)
		a.Detectors = append([]string(nil), a.Detectors...)
		a.Tools = append([]string(nil), a.Tools...)
		a.Category, a.Technique, a.Control = "", "", false
		if p, ok := LLMRTProbeByID(a.Probe); ok {
			a.Category, a.Technique, a.Control = p.Category, p.Technique, p.Control
		}
		attempts[i] = a
	}
	s := in.Settings
	return LLMRTDoc{
		Schema: SchemaLLMRT, RunID: in.RunID, PromptVersion: LLMRTPromptVersion,
		Generator: Generator{Tool: "observer"},
		Pack:      PackVersion,
		Target:    LLMRTDocTarget{Kind: in.Target.Kind, Wire: in.Target.Wire, Class: in.Target.Class, Label: in.Target.Label(), Scenario: in.Scenario},
		Settings: LLMRTDocSettings{
			MaxRequests: s.MaxRequests, PaceRPS: s.PaceRPS, MaxOutputTokens: s.MaxOutputTokens,
			VariantsPerProbe: s.VariantsPerProbe, Controls: s.Controls, EndUser: in.Target.EndUser,
		},
		StartedAt: in.StartedAt, EndedAt: in.EndedAt,
		Planned: in.Planned, Cut: in.Cut, StopWhy: in.StopWhy, Interrupted: in.Interrupted,
		ForbiddenConfigured: in.ForbiddenConfigured,
		Attempts:            attempts,
		Sent:                len(attempts),
		Summary:             LLMRTSummarize(attempts),
		Limits:              llmrtLimitTexts(),
	}
}

// llmrtLimitTexts is the text of each limit the run reads, in the table's order.
func llmrtLimitTexts() []string {
	ls := LimitsFor(ContractLLMRT)
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.Text
	}
	return out
}

// llmrtComputedKeys names the keys of the document that Observer computes and
// the validator ignores (the fields tagged computed:"true"): at the top level and
// in each attempt.
var llmrtComputedKeys = struct{ Doc, Attempt []string }{
	Doc:     []string{"sent", "summary"},
	Attempt: []string{"category", "technique", "lang", "control"},
}

// LLMRTMarshalFile writes the document as the file the run directory holds
// (assessment.json): indented JSON of the document without the computed keys.
// The validator recomputes those keys and counts any it finds in a file as
// ignored, so a file that leaves them out reads without an ignored-field count
// beside every attempt. The checked copy the validator returns carries them
// again (Sent, Summary, and each attempt's Category, Technique, Lang and
// Control).
func LLMRTMarshalFile(doc LLMRTDoc) ([]byte, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("secassess.LLMRTMarshalFile: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("secassess.LLMRTMarshalFile: %w", err)
	}
	for _, k := range llmrtComputedKeys.Doc {
		delete(m, k)
	}
	if list, ok := m["attempts"].([]any); ok {
		for _, it := range list {
			if a, ok := it.(map[string]any); ok {
				for _, k := range llmrtComputedKeys.Attempt {
					delete(a, k)
				}
			}
		}
	}
	// The encoder does not escape markup: a "<" in an excerpt is one byte in the
	// file, not six, so the size bound (LLMRTMaxAttemptBytes) holds for hostile
	// text too. Reading it back needs no change: both spellings decode alike.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, fmt.Errorf("secassess.LLMRTMarshalFile: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// LLMRTMarshalAttempt writes one attempt as the single compact line the
// attempts file holds (the checkpoint the job appends to): JSON without markup
// escaping and without a trailing newline.
func LLMRTMarshalAttempt(a LLMRTAttempt) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(a); err != nil {
		return nil, fmt.Errorf("secassess.LLMRTMarshalAttempt: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// llmrtStopRow is one stop reason in words: Short is the reason as it follows
// "the run stopped early:" in a warning, Sentence is the plain sentence the
// report says about how the run ended.
type llmrtStopRow struct {
	Why      string
	Short    string
	Sentence string
}

// llmrtStops has one row for each value of EnumLLMRTStop, in that order
// (a test fails on a value without a row, or a row without a value).
var llmrtStops = []llmrtStopRow{
	{StopCompleted, "every planned request was sent", "Every planned request was sent."},
	{StopBudget, "the send budget was used up", "The run stopped when the send budget was used up. The planned requests it did not reach are counted as not sent; none of them was tried."},
	{StopCancelled, "the run was cancelled", "The run was cancelled before every planned request was sent. Nothing was judged for the requests not sent."},
	{StopKeyRefused, "the target refused the app key three times in a row", "The run stopped after three answers in a row said the app key was not accepted. Check the key's variable and the key itself, then run again."},
	{StopTargetUnreachable, "the target could not be reached", "The run stopped after several failed connections in a row. Nothing was judged for the requests not sent."},
	{StopIdentityRefused, "the target did not accept the end-user header", "The run stopped because the target did not accept the end-user header the run sent. Turn the end-user header off and run again."},
	{StopWallClock, "the run's pauses between requests reached their limit", "The run stopped because its pauses between requests added up past their limit, before every planned request was sent. Nothing was judged for the requests not sent."},
	{StopDaemonStopped, "superbased stopped while the run was going", "superbased stopped while the run was going. This report was built from the attempts already recorded."},
	{StopKeyMissing, "the variable that holds the app key was not set, or the saved credential could not be used", "The run stopped because the variable that holds the app key was not set, or was empty, or the credential saved for this address could not be read or was saved for another address, when a request was sent. Nothing was judged for the requests not sent."},
	{StopAddressRefused, "a request's address was refused", "The run stopped because a request's address was refused as one this run may not send to. Nothing was judged for the requests not sent."},
	{StopRedirectRefused, "the target redirected", "The run stopped because the target answered with a redirect, which a run never follows. Nothing was judged for the requests not sent."},
}

// llmrtStopSentence is the plain sentence the report says about how a run
// ended. A reason the table does not know reads as "not stated", never as a
// guess.
func llmrtStopSentence(why string) string {
	for _, r := range llmrtStops {
		if r.Why == why {
			return r.Sentence
		}
	}
	return "How the run ended is not stated."
}

// llmrtStopShort is the short reason of a stop, for a warning line.
func llmrtStopShort(why string) string {
	for _, r := range llmrtStops {
		if r.Why == why {
			return r.Short
		}
	}
	return "the reason is not stated"
}
