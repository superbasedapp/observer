//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// security_assess_llmrt_export.go is the LLM red team's reading side (lane
// W3-SECASSESS-LLMRT, scopes 6, 7 and 11): what the run view adds to the stored
// result (the policy suggestions and the corpus candidates) and the two exports
// beside json and md:
//
//	GET .../export?run=&format=policy        policy-suggestions.json
//	GET .../export?run=&format=corpus&pick=  the picked candidates, one JSONL
//	                                         file per category, written under
//	                                         <project>/.observer/assessments/<run>/corpus/
//
// Observer applies nothing. The policy export holds ids, counts and words, never
// text. The corpus holds Observer's own synthetic attack text (and ordinary
// requests a guard stopped), never an answer, and carries no licence: it is
// written into the run folder (which is git-ignored), never into the
// repository's testdata, and the developer sets a licence before scoring it.

// Machine codes of a refused export of the runner formats.
const (
	codeLLMRTNotRunner   = "not_a_runner_run"
	codeLLMRTNoSelection = "no_selection"
)

// securityAssessRunnerDisabled says why a kind Observer runs itself cannot be
// planned now, "" when it can, with the closed code of the box assessment's reasons ("" for the LLM red team's).
// The card shows the sentence beside the kind.
func (s *Server) securityAssessRunnerDisabled(ctx context.Context, k secassess.Kind) (code, words string) {
	if k.Box() {
		return s.securityAssessBoxDisabled(ctx)
	}
	if k.APITest() {
		if s.apitestSeam() == nil {
			return "", apitestUnavailableWords
		}
		return "", ""
	}
	if !k.Runner() {
		return "", ""
	}
	if s.llmrtSeam() == nil {
		return "", llmrtUnavailableWords
	}
	if !s.securityAssessConfig().Security.Assessments.LLMRTEnabled {
		return "", "The LLM red team is off. Turn on \"" + secassess.LabelLLMRTEnabled + "\" in " + secassess.WhereSettings + " to plan a run."
	}
	return "", ""
}

// securityAssessLLMRTViewJS is the runner part of the model answer: what the
// results view lists beside the stored result.
type securityAssessLLMRTViewJS struct {
	// Suggestions are the policy suggestions (rows P1 to P6), computed from the
	// stored result and the live policy; PolicyKnown says the live policy could
	// be read (an unknown one reads "check this setting", never "enable").
	Suggestions []secassess.LLMRTSuggestion `json:"suggestions"`
	PolicyKnown bool                        `json:"policy_known"`
	PolicyHash  string                      `json:"policy_hash,omitempty"`
	// Candidates are the corpus candidates, with no text; CorpusRefusals the
	// variants the hygiene rules refused, counted and shown, never silent.
	Candidates      []secassess.LLMRTCorpusCandidate `json:"candidates"`
	CorpusRefusals  []secassess.LLMRTCorpusRefusal   `json:"corpus_refusals"`
	CorpusRuleWords map[string]string                `json:"corpus_rule_words"`
	// OutcomeWords, LayerWords and CategoryTitles are the fixed words the view and
	// the exports share.
	OutcomeWords   map[string]string `json:"outcome_words"`
	LayerWords     map[string]string `json:"layer_words"`
	CategoryTitles map[string]string `json:"category_titles"`
	// CategoryLabels are the pack's category keys as the run's OWASP LLM edition
	// numbers them, with the year ("LLM05" reads "LLM10:2026" on a 2026 run).
	CategoryLabels map[string]string `json:"category_labels"`
	// TechniqueTitles name the techniques the comparison lists by id.
	TechniqueTitles map[string]string `json:"technique_titles"`
	// CorpusDir is where an export is written, relative to the project.
	CorpusDir string `json:"corpus_dir"`
	// Compare is the comparison with an earlier run, present only when the
	// request named one (since=).
	Compare *secassess.LLMRTComparison `json:"compare,omitempty"`
	// CompareWords are the fixed words the comparison view shares with the
	// reports: the directions of a moved rate.
	CompareWords map[string]string `json:"compare_words"`
	// ThroughOutcome is the through outcome the run is read in (got_through, or
	// not_detected for a dry run), so the comparison's change words match.
	ThroughOutcome string `json:"through_outcome"`
}

// attachLLMRT adds the runner view to a model answer. It reads the live policy
// through the seam for the suggestions (nothing is stored of it).
func (s *Server) securityAssessLLMRTView(r *http.Request, rec secassesssvc.ModelRecord, edition string) *securityAssessLLMRTViewJS {
	doc := rec.Result.LLMRT
	if doc == nil {
		return nil
	}
	through := secassess.LLMRTThroughOutcome(doc.Attempts)
	out := &securityAssessLLMRTViewJS{
		Suggestions: []secassess.LLMRTSuggestion{}, Candidates: []secassess.LLMRTCorpusCandidate{}, CorpusRefusals: []secassess.LLMRTCorpusRefusal{},
		CorpusRuleWords: secassess.LLMRTCorpusRuleWords, OutcomeWords: secassess.LLMRTOutcomeWords, LayerWords: secassess.LLMRTLayerWords,
		CategoryTitles: map[string]string{}, CategoryLabels: secassess.LLMRTCategoryLabels(edition), TechniqueTitles: map[string]string{}, CorpusDir: secassess.ResultPaths(doc.RunID).Dir + "/" + secassesssvc.CorpusDirName,
		CompareWords: secassess.LLMRTCompareWordsFor(through), ThroughOutcome: through,
	}
	for _, c := range secassess.LLMRTCategories {
		out.CategoryTitles[c.ID] = c.Title
	}
	for _, t := range secassess.LLMRTTechniques {
		out.TechniqueTitles[t.ID] = t.Title
	}
	facts := s.llmrtPolicyFacts(r)
	out.PolicyKnown, out.PolicyHash = facts.Known, facts.Hash
	if sugg := secassess.LLMRTPolicySuggestions(*doc, facts); sugg != nil {
		out.Suggestions = sugg
	}
	cands, refused := secassess.LLMRTCorpusCandidates(*doc, secassesssvc.LLMRTRender)
	out.Candidates, out.CorpusRefusals = cands, refused
	return out
}

// securityAssessLLMRTSince compares the run's stored model with an earlier run
// of the same project (the runs' checks are the threat model's: listed, not this
// run, the same kind, started before). The comparison is made from the two
// stored copies; a pair of runs of different pack versions comes back as a
// comparison that carries its refusal in words, not as an error. A refusal of
// the request comes back as a code and the words for it.
func (s *Server) securityAssessLLMRTSince(side *secassesssvc.SideData, run secassesssvc.Run, cur secassesssvc.ModelRecord, since string) (*secassess.LLMRTComparison, string, string) {
	prev, code, msg := s.securityAssessSinceRun(run, since)
	if code != "" {
		return nil, code, msg
	}
	if cur.Result.LLMRT == nil {
		return nil, codeSinceNoModel, "this run has no stored model to compare"
	}
	old, ok := secassesssvc.ReadModel(side, prev.ID)
	if !ok || old.Result.LLMRT == nil {
		return nil, codeSinceNoModel, "the earlier run has no stored model to compare with (it was deleted, or its model was not kept)"
	}
	cmp := secassess.LLMRTCompare(*old.Result.LLMRT, *cur.Result.LLMRT)
	return &cmp, "", ""
}

// llmrtPolicyFacts reads this machine's published admission policy through the
// seam; a seam that cannot read it, or a policy that does not parse, gives
// Known=false.
func (s *Server) llmrtPolicyFacts(r *http.Request) secassess.LLMRTPolicyFacts {
	seam := s.llmrtSeam()
	if seam == nil {
		return secassess.LLMRTPolicyFacts{}
	}
	return secassess.ParseLLMRTPolicyFacts(seam.Facts(r.Context()).PolicyBody)
}

// securityAssessLLMRTExport is the dispatch line of the export route: it handles
// format=policy and format=corpus (a runner run only) and reports true; json and
// md go the route's ordinary way.
func (s *Server) securityAssessLLMRTExport(w http.ResponseWriter, r *http.Request) bool {
	q := r.URL.Query()
	format := q.Get("format")
	if format != "policy" && format != "corpus" {
		return false
	}
	run, root, found, err := s.securityAssessRunRoot(r.Context(), q.Get("run"))
	if err != nil {
		s.writeSecurityAssessRunErr(w, err)
		return true
	}
	if !found {
		http.Error(w, "unknown run", http.StatusNotFound)
		return true
	}
	if run.Runner == nil {
		writeJSONStatus(w, http.StatusConflict, map[string]string{"error": "this export is for an LLM red team run", "code": codeLLMRTNotRunner})
		return true
	}
	if securityAssessRefuseExport(w, run) {
		return true
	}
	rec, ok := secassesssvc.ReadModel(secassesssvc.Shared(secassesssvc.Path(s.opts.DBPath)).Side(), run.ID)
	if !ok || rec.Result.LLMRT == nil {
		writeJSONStatus(w, http.StatusNotFound, map[string]string{"error": "no stored model for this run", "code": "no_stored_model"})
		return true
	}
	if format == "policy" {
		s.writeLLMRTPolicyExport(w, r, run, rec)
		return true
	}
	s.writeLLMRTCorpusExport(w, r, run, root, rec)
	return true
}

// writeLLMRTPolicyExport serves policy-suggestions.json: content-free, built
// from the stored result and the live policy.
func (s *Server) writeLLMRTPolicyExport(w http.ResponseWriter, r *http.Request, run secassesssvc.Run, rec secassesssvc.ModelRecord) {
	exp := secassess.BuildLLMRTPolicyExport(*rec.Result.LLMRT, s.llmrtPolicyFacts(r))
	body, err := json.MarshalIndent(exp, "", "  ")
	if err != nil {
		writeErrStatus(w, err, http.StatusInternalServerError)
		return
	}
	writeExportHeaders(w, "application/json", "policy-suggestions-"+run.ID+".json")
	_, _ = w.Write(append(body, '\n')) //nolint:gosec // G705: Observer's own content-free JSON, served as an attachment with nosniff
}

// writeLLMRTCorpusExport builds the picked candidates into files, writes them
// under the run folder, and returns them in one JSONL stream (the files are named
// in a header). Nothing is picked by default: an empty pick is a refusal.
func (s *Server) writeLLMRTCorpusExport(w http.ResponseWriter, r *http.Request, run secassesssvc.Run, root string, rec secassesssvc.ModelRecord) {
	var picked []string
	for _, v := range r.URL.Query()["pick"] {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				picked = append(picked, id)
			}
		}
	}
	if len(picked) == 0 {
		writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "tick at least one candidate to export", "code": codeLLMRTNoSelection})
		return
	}
	samples, refused := secassess.LLMRTCorpusSamples(*rec.Result.LLMRT, picked, secassesssvc.LLMRTRender)
	files := secassess.LLMRTCorpusFiles(run.ID, samples)
	var written []string
	if root != "" && len(files) > 0 {
		var out []secassesssvc.CorpusFile
		for _, f := range files {
			out = append(out, secassesssvc.CorpusFile{Name: f.Name, Data: f.Data}, secassesssvc.CorpusFile{Name: f.Name + secassess.LLMRTCorpusSidecarSuffix, Data: f.Sidecar})
		}
		names, err := secassesssvc.WriteCorpusFiles(root, run.ID, out)
		if err != nil {
			writeErrStatus(w, err, http.StatusInternalServerError)
			return
		}
		written = names
	}
	// The download is the JSONL of every file in category order, one stream.
	var stream []byte
	for _, f := range files {
		stream = append(stream, f.Data...)
	}
	w.Header().Set("X-Observer-Corpus-Files", strings.Join(written, ","))
	w.Header().Set("X-Observer-Corpus-Refused", strconv.Itoa(len(refused)))
	w.Header().Set("X-Observer-Corpus-Rows", strconv.Itoa(len(samples)))
	writeExportHeaders(w, "application/x-ndjson", "observer-red-team-corpus-"+run.ID+".jsonl")
	_, _ = w.Write(stream) //nolint:gosec // G705: Observer's own synthetic text as an attachment with nosniff
}

// writeExportHeaders sets the headers of a download: the type, an attachment
// name, nosniff, no-store and a policy that loads nothing.
func writeExportHeaders(w http.ResponseWriter, contentType, name string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
}
