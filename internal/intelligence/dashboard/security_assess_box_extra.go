//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/costtext"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/intelligence/cost"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_extra.go is the part of the box assessment that goes beyond
// the scan box: what the plan says about the run, fetch and review boxes (the saved
// profiles each is made from, the model review's providers and cost, the extra
// hosts), the one route that adds to them (box-profiles, a person's action: R-165)
// and the price reads the review's cost needs. It does no I/O of its own: the saved
// profiles and keys are read through the dashapi.Box seam, and no sandbox provider
// is named here.

// securityAssessBoxProfileJS is one saved profile as the plan shows it.
type securityAssessBoxProfileJS struct {
	Name string `json:"name"`
	// Known says the row's saved profiles were read for this plan; a plan whose steps
	// need none leaves them unread, which is not the same as missing.
	Known     bool   `json:"known"`
	Exists    bool   `json:"exists"`
	Network   string `json:"network,omitempty"`
	MemoryMiB int    `json:"memory_mib,omitempty"`
	// Hosts are the hosts a box from the profile reaches (its derived network).
	Hosts []string `json:"hosts,omitempty"`
	Words string   `json:"words"`
}

// securityAssessBoxProviderJS is one review provider as the picker shows it: where
// its key stands on the node and what to do about it, never a key.
type securityAssessBoxProviderJS struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Host   string `json:"host"`
	Secret string `json:"secret,omitempty"`
	// Free marks a provider whose models need no key and that a box cannot call.
	Free   bool                       `json:"free,omitempty"`
	Models []securityAssessBoxModelJS `json:"models"`
	// Key is "ready" (the secret exists, bound to the host), "missing", "plain",
	// "wrong_host", "unsupported" or "unread" (the plan did not ask the node);
	// KeyWords says it in a sentence.
	Key      string `json:"key"`
	KeyWords string `json:"key_words"`
	// Profile is the provider's review profile on the node; CanOfferProfile says the
	// key is ready and the profile is missing, so the person can have it made.
	Profile         securityAssessBoxProfileJS `json:"profile"`
	CanOfferProfile bool                       `json:"can_offer_profile"`
}

type securityAssessBoxModelJS struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// securityAssessBoxReviewJS is the plan's review block: the choice as read, what
// the review would cost and send, and the providers the person may pick.
type securityAssessBoxReviewJS struct {
	// Model echoes the request's choice ("provider:model"); Provider, Host and
	// ModelID are its parts when it names a known provider.
	Model    string `json:"model,omitempty"`
	Provider string `json:"provider,omitempty"`
	Host     string `json:"host,omitempty"`
	ModelID  string `json:"model_id,omitempty"`
	// Words says what the review sends and where; CostWords what it costs, as it is:
	// paid for a keyed model (with a figure only when the price table knows the model),
	// free for a model the provider answers at no charge.
	Words     string `json:"words"`
	CostWords string `json:"cost_words,omitempty"`
	Paid      bool   `json:"paid,omitempty"`
	Free      bool   `json:"free,omitempty"`
	// Priced says the price table knows the model; MaxUSD is then the most the plan
	// expects it to cost (only when the developer's cost display shows dollars).
	Priced    bool                          `json:"priced,omitempty"`
	MaxUSD    float64                       `json:"max_usd,omitempty"`
	Providers []securityAssessBoxProviderJS `json:"providers"`
	Limits    []string                      `json:"limits"`
}

// boxLimitsOf is the honest limits of the steps the plan has: a plan of the default
// steps says what a static scan does not show, a plan that runs code or asks a model
// says what that is worth too.
func boxLimitsOf(steps []string) []string {
	var st []secassess.BoxStep
	for _, id := range steps {
		st = append(st, secassess.BoxStep(id))
	}
	return secassess.BoxLimitsFor(st)
}

// boxProfileView is one profile as the plan shows it; known says the facts were read.
func boxProfileView(name string, p secassess.BoxProfileFact, known bool) securityAssessBoxProfileJS {
	if !known {
		return securityAssessBoxProfileJS{Name: name, Words: "Not read: no step of this plan makes a box from it."}
	}
	words := "Not on the node yet."
	if p.Exists {
		words = "On the node"
		if p.Network != "" {
			words += ", network " + p.Network
		}
		if p.MemoryMiB > 0 {
			words += ", " + strconv.Itoa(p.MemoryMiB/1024) + " GiB memory"
		}
		words += "."
	}
	return securityAssessBoxProfileJS{Name: name, Known: true, Exists: p.Exists, Network: p.Network, MemoryMiB: p.MemoryMiB, Hosts: slices.Clone(p.Hosts), Words: words}
}

// boxHostListed says host is among hosts (a host name is not case-sensitive).
func boxHostListed(hosts []string, host string) bool {
	return slices.ContainsFunc(hosts, func(h string) bool { return strings.EqualFold(h, host) })
}

// boxProfilesLackExtraHosts says a profile on the node lacks an extra host its offer
// names (made before the organization's network list allowed it): Create profiles
// then adds it.
func boxProfilesLackExtraHosts(f secassess.BoxSetupFacts) bool {
	for _, spec := range secassess.BoxProfileOffers() {
		var p secassess.BoxProfileFact
		switch spec.Name {
		case secassess.BoxProfileRun:
			p = f.Run
		case secassess.BoxProfileFetch:
			p = f.Fetch
		default:
			continue
		}
		if !p.Exists || p.Network != "limited" {
			continue
		}
		for _, h := range spec.Allow {
			if _, extra := secassess.BoxExtraHostOf(h); extra && !boxHostListed(p.Hosts, h) {
				return true
			}
		}
	}
	return false
}

// boxCanOfferProfiles says a profile is missing (or lacks an extra host the setting
// allows) and the row can make it. known says the plan read the profiles.
func boxCanOfferProfiles(seam *dashapi.Box, f secassess.BoxSetupFacts, known, extraHostsOff bool) bool {
	if seam == nil || seam.OfferProfiles == nil || !known {
		return false
	}
	return !f.Run.Exists || !f.Fetch.Exists || (!extraHostsOff && boxProfilesLackExtraHosts(f))
}

// boxShowUSD says whether the developer's cost display shows dollars (T-204): the
// review's cost sentences and its dollar ceiling carry a dollar figure only then. A
// display this node cannot establish is token usage, never dollars.
func (s *Server) boxShowUSD(ctx context.Context) bool {
	return !costtext.Tokens(s.statuslineCostDisplay(ctx))
}

// boxModelPrice reads a model's list price (dollars per million input and output
// tokens) from the machine's price table; priced is false for a model it does not
// know, and no price is then made up.
func (s *Server) boxModelPrice(model string) (in, out float64, priced bool) {
	if s.opts.CostEngine == nil {
		return 0, 0, false
	}
	p, ok := s.opts.CostEngine.Lookup(model)
	if !ok {
		return 0, 0, false
	}
	return p.Input, p.Output, true
}

// boxReviewCost prices a review's tokens by the machine's price table.
func (s *Server) boxReviewCost(model string, promptTokens, completionTokens int64) (usd float64, priced bool) {
	if s.opts.CostEngine == nil {
		return 0, false
	}
	return s.opts.CostEngine.Compute(model, cost.TokenBundle{Input: promptTokens, Output: completionTokens})
}

// boxReviewBlock builds the plan's review block from the request and the row's
// saved facts; known says the plan read them, usd that dollars may be shown. The
// block is always there so the dialog can offer the choice.
func (s *Server) boxReviewBlock(req secassess.BoxRequest, setup secassess.BoxSetupFacts, known bool, manifestBytes int64, usd bool) securityAssessBoxReviewJS {
	js := securityAssessBoxReviewJS{Model: req.ReviewModel, Providers: []securityAssessBoxProviderJS{}, Limits: append([]string(nil), secassess.BoxReviewLimits...)}
	for _, p := range secassess.BoxReviewProviders() {
		pj := securityAssessBoxProviderJS{ID: p.ID, Title: p.Title, Host: p.Host, Secret: p.Secret, Free: p.Free, Models: []securityAssessBoxModelJS{}, Key: "ready"}
		for _, m := range p.Models {
			pj.Models = append(pj.Models, securityAssessBoxModelJS{ID: m.ID, Label: m.Label})
		}
		rf := setup.Review[p.ID]
		switch {
		case p.Free:
			pj.Key, pj.KeyWords = "unsupported", "These models answer only the client the provider ships, and a request made from a box is refused, so a review box cannot call them."
		case !known:
			pj.Key, pj.KeyWords = "unread", "Add the model review step to read where the key for "+p.Host+" stands on the node."
		case setup.ReviewErr != "":
			pj.Key, pj.KeyWords = "unread", "The sandbox's secrets could not be read, so where the key for "+p.Host+" stands is not known: "+secassess.CleanText(setup.ReviewErr, 200)
		case !rf.SecretExists:
			pj.Key, pj.KeyWords = "missing", "The node has no secret named "+p.Secret+". Add it in the sandbox provider's portal (Secrets) with your key, bound to "+p.Host+"."
		case !rf.SecretBound:
			pj.Key, pj.KeyWords = "plain", "The secret "+p.Secret+" is a plain secret: a box would hold the real key. Set it again bound to "+p.Host+"."
		case !boxHostListed(rf.SecretHosts, p.Host):
			pj.Key, pj.KeyWords = "wrong_host", "The secret "+p.Secret+" is bound to "+strings.Join(rf.SecretHosts, ", ")+", not to "+p.Host+"."
		default:
			pj.KeyWords = "The key " + p.Secret + " is bound to " + p.Host + ": the box sees a placeholder and the node puts the real key in for requests to that host only."
		}
		if !p.Free {
			pj.Profile = boxProfileView(secassess.BoxReviewProfileName(p.ID), rf.Profile, known)
			pj.CanOfferProfile = known && pj.Key == "ready" && !rf.Profile.Exists
		}
		js.Providers = append(js.Providers, pj)
	}
	choice, code := secassess.BoxParseReviewModel(req.ReviewModel)
	if code != "" {
		return js
	}
	js.Provider, js.Host, js.ModelID = choice.Provider.ID, choice.Provider.Host, choice.Model
	js.Free, js.Paid = choice.Free(), !choice.Free()
	in, out, priced := s.boxModelPrice(choice.Model)
	js.Priced = priced
	n := min(manifestBytes, int64(secassess.BoxReviewMaxBytes))
	js.CostWords = secassess.BoxReviewPlanCost(choice, n, priced, in, out, usd)
	if usd && priced && !choice.Free() {
		js.MaxUSD = float64(n/3+800)/1e6*in + float64(secassess.BoxReviewMaxReplyTokens)/1e6*out
	}
	js.Words = "Up to " + strconv.Itoa(secassess.BoxReviewMaxFiles) + " files, at most " + strconv.Itoa(secassess.BoxReviewMaxBytes>>10) + " KiB of text, go to " + choice.Provider.Host +
		" from a separate review box, after files the secrets detectors flag are held back and secret-shaped values are replaced."
	return js
}

// boxProviderTitle is the title of the provider a "provider:model" names ("the
// provider" when it names none the table knows).
func boxProviderTitle(model string) string {
	if c, bad := secassess.BoxParseReviewModel(model); bad == "" {
		return c.Provider.Title
	}
	return "the provider"
}

// ---- the profile offer ----

type securityAssessBoxProfilesJS struct {
	Results []dashapi.BoxProfileResult `json:"profiles"`
}

// boxProfilesRow is the sandbox row an offer is made on: the one the person named,
// else the one row that can make boxes from a saved profile (a machine with several
// is told to name one).
func boxProfilesRow(ctx context.Context, seam *dashapi.Box, want string) (string, string) {
	var fit []string
	for _, r := range seam.Facts(ctx, dashapi.BoxQuery{}).Rows {
		if !r.Setup.Offered || !r.Connected {
			continue
		}
		if want != "" && r.ID == want {
			return r.ID, ""
		}
		fit = append(fit, r.ID)
	}
	switch {
	case want != "":
		return "", "That sandbox is not one that makes boxes from a saved profile on this machine."
	case len(fit) == 1:
		return fit[0], ""
	case len(fit) == 0:
		return "", "No connected sandbox here makes boxes from a saved profile."
	}
	return "", "More than one sandbox makes boxes from a saved profile: name the one to use."
}

// handleSecurityAssessBoxProfiles serves POST /api/security/assessments/box-profiles:
// it creates the run and fetch profiles that do not exist on the sandbox row yet, and
// adds to a profile that is already there the extra hosts it lacks while the extra
// hosts are on. With {"review": "<provider>"} it makes that provider's review profile
// instead (it links the model key, bound to the provider's host). It is a person's
// action: the route is under R-165 (an agent's request for it is denied in enforce
// mode), and the answer says what was made, what was there and what could not be made
// (a plan limit, for one) in a sentence.
func (s *Server) handleSecurityAssessBoxProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !requireJSONConfirm(w, r) {
		return
	}
	seam := s.boxSeam()
	if seam == nil || seam.OfferProfiles == nil {
		writeSecurityAssessRefusal(w, http.StatusServiceUnavailable, "", codeBoxUnavailable, boxUnavailableWords)
		return
	}
	var body struct {
		// Row is the sandbox row to make them on ("" reads as the only one that can).
		Row string `json:"row"`
		// Review names a provider whose review profile is to be made; empty makes the
		// run and fetch profiles.
		Review string `json:"review"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	if !s.securityAssessConfig().Security.Assessments.BoxEnabled {
		writeSecurityAssessRefusal(w, http.StatusConflict, "B0", secassess.BoxRefusalOff, secassess.BoxOffWords())
		return
	}
	row, why := boxProfilesRow(r.Context(), seam, strings.TrimSpace(body.Row))
	if why != "" {
		writeSecurityAssessRefusal(w, http.StatusConflict, "B2", secassess.BoxRefusalNoSetup, why)
		return
	}
	if body.Review != "" {
		p, known := secassess.BoxReviewProviderByID(body.Review)
		if !known || p.Free || seam.OfferReviewProfile == nil {
			writeSecurityAssessRefusal(w, http.StatusBadRequest, "B14", secassess.BoxRefusalReviewBadModel, "That is not a provider a review box can call.")
			return
		}
		res, err := seam.OfferReviewProfile(r.Context(), row, p.ID)
		if err != nil {
			writeJSONStatus(w, http.StatusConflict, map[string]any{"error": secassess.CleanText(err.Error(), 300), "code": codeBoxUnavailable, "profiles": []dashapi.BoxProfileResult{res}})
			return
		}
		writeJSON(w, securityAssessBoxProfilesJS{Results: []dashapi.BoxProfileResult{res}})
		return
	}
	res, err := seam.OfferProfiles(r.Context(), row)
	if err != nil {
		writeJSONStatus(w, http.StatusConflict, map[string]any{"error": secassess.CleanText(err.Error(), 300), "code": codeBoxUnavailable, "profiles": res})
		return
	}
	writeJSON(w, securityAssessBoxProfilesJS{Results: res})
}
