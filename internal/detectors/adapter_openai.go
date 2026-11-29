package detectors

import (
	"regexp"
	"sort"
)

// adapter_openai.go is the OpenAI moderation row.
//
// API: POST https://api.openai.com/v1/moderations (the v1 REST API), model
// omni-moderation-latest unless the detector names another moderation
// model. The input array carries the segments (Batch); results[i] answers
// input[i]. Every category comes back as one finding with its score, and
// the finding is blocked when OpenAI set that category's flag.

// OpenAI moderation limits.
const (
	openAIModerationURL          = "https://api.openai.com/v1/moderations"
	openAIDefaultModerationModel = "omni-moderation-latest"
	// openAIMaxSegmentBytes: the moderation models take inputs of up to
	// 32,768 tokens; a byte-level tokenizer emits at most one token per
	// byte, so a segment of at most this many bytes fits.
	openAIMaxSegmentBytes = 32768
	// openAIMaxInputsPerRequest bounds the input array of one request
	// (OpenAI documents up to 32 text inputs per moderation request).
	openAIMaxInputsPerRequest = 32
)

// openAIModerationModelRE is the moderation model family.
var openAIModerationModelRE = regexp.MustCompile(`^(omni|text)-moderation-[a-z0-9-]{1,40}$`)

var rowOpenAIModeration = Adapter{
	Kind:             KindOpenAIModeration,
	Transport:        TransportVendorOpenAI,
	Sign:             SignBearer,
	Unit:             UnitRequest,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: 0.5,
	MaxSegmentBytes:  openAIMaxSegmentBytes,
	Caps:             Capabilities{Block: true, Categories: true, Scores: true, Batch: true, Content: true},
	Recipient:        "OpenAI: the moderation endpoint at api.openai.com, under your OpenAI API key",
	Fields:           []string{"model", "threshold", "categories"},
	Credential:       []string{"api_key"},
	Validate:         validateOpenAIModeration,
	Build:            buildOpenAIModeration,
	Parse:            parseOpenAIModeration,
}

func validateOpenAIModeration(c Config) error {
	if c.Model != "" && !openAIModerationModelRE.MatchString(c.Model) {
		return configError("model %q is not an OpenAI moderation model (for example %s)", c.Model, openAIDefaultModerationModel)
	}
	if c.UpstreamID != "" {
		return configError("upstream_id does not apply to this detector")
	}
	if c.AuthMode != "" {
		return configError("auth_mode does not apply to this detector")
	}
	return nil
}

type openAIModerationRequest struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
}

func buildOpenAIModeration(c Config, in Input) ([]Request, error) {
	if err := checkBuild(KindOpenAIModeration, openAIMaxSegmentBytes, in); err != nil {
		return nil, err
	}
	model := c.Model
	if model == "" {
		model = openAIDefaultModerationModel
	}
	segs := nonEmptySegments(in)
	var out []Request
	for len(segs) > 0 {
		n := min(len(segs), openAIMaxInputsPerRequest)
		chunk := segs[:n]
		segs = segs[n:]
		body := openAIModerationRequest{Model: model}
		for _, i := range chunk {
			body.Input = append(body.Input, in.Segments[i])
		}
		req, err := jsonRequest(openAIModerationURL, SignBearer, chunk, body)
		if err != nil {
			return nil, err
		}
		out = append(out, req)
	}
	return out, nil
}

type openAIModerationResponse struct {
	Results []struct {
		Flagged        bool               `json:"flagged"`
		Categories     map[string]bool    `json:"categories"`
		CategoryScores map[string]float64 `json:"category_scores"`
	} `json:"results"`
}

func parseOpenAIModeration(_ Config, req Request, status int, body []byte) (Verdict, error) {
	var r openAIModerationResponse
	if err := decodeResponse(status, body, &r); err != nil {
		return Verdict{}, err
	}
	if len(r.Results) != len(req.Segments) {
		return Verdict{}, responseError("%d results for %d inputs", len(r.Results), len(req.Segments))
	}
	var v Verdict
	for pos, res := range r.Results {
		seg, _ := segmentAt(req, pos)
		if len(res.CategoryScores)+len(v.Findings) > maxFindingsPerResponse {
			return Verdict{}, responseError("more than %d findings", maxFindingsPerResponse)
		}
		names := make([]string, 0, len(res.CategoryScores))
		for name := range res.CategoryScores {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			s := res.CategoryScores[name]
			if !scoreOK(s) {
				return Verdict{}, responseError("category score outside [0, 1]")
			}
			v.Findings = append(v.Findings, Finding{Segment: seg, Category: normCategory("", name), Score: s, Blocked: res.Categories[name]})
		}
		if res.Flagged {
			v.Blocked = true
		}
	}
	return v, nil
}
