package detectors

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/modelsampling"
)

// adapter_upstream.go holds the rows that call a guard model the
// organization serves behind one of its own AI gateway upstreams, as an
// OpenAI-compatible chat completion (POST <upstream>/v1/chat/completions;
// the body is the Chat Completions request shape). detectorsnet hands the
// body to the gateway's upstream lane, so no new provider and no new host is
// involved. One request per segment; usage.total_tokens is the units.
//
//   - llama_guard: Llama Guard 3 or 4 served with its own chat template,
//     which wraps the user turn in the classification prompt. The reply is
//     "safe", or "unsafe" and a line of hazard codes ("S1,S10").
//   - prompt_guard: Prompt Guard (1 or 2) behind a serving wrapper that
//     answers a chat completion with the label (see promptGuardContract).
//   - upstream_phi: a PHI-extraction prompt to a general model, answered
//     as JSON offsets only.

// upstreamMaxSegmentBytes bounds one segment sent to an org guard model. The
// model's own context window is the organization's; this keeps one
// classification call small enough to sit on the request path.
const upstreamMaxSegmentBytes = 64 << 10

// upstreamRecipient is the recipient wording of every upstream row.
const upstreamRecipient = "The model provider behind the gateway upstream you choose (your own model server, or a provider you already send model calls to)"

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model          string            `json:"model"`
	Messages       []chatMessage     `json:"messages"`
	MaxTokens      int               `json:"max_tokens"`
	Temperature    *float64          `json:"temperature,omitempty"`
	ResponseFormat map[string]string `json:"response_format,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content *string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		TotalTokens int64 `json:"total_tokens"`
	} `json:"usage"`
}

// validateUpstream is the shared Validate of the upstream rows (the shared
// rules already require upstream_id and model).
func validateUpstream(c Config) error {
	if c.AuthMode != "" {
		return configError("auth_mode does not apply to this detector")
	}
	if c.Region != "" || c.GuardrailID != "" || c.GuardrailVersion != "" {
		return configError("region and guardrail fields do not apply to this detector")
	}
	return nil
}

// buildChat builds one chat request per non-empty segment.
func buildChat(k Kind, in Input, mk func(seg string) chatRequest) ([]Request, error) {
	if err := checkBuild(k, upstreamMaxSegmentBytes, in); err != nil {
		return nil, err
	}
	var out []Request
	for _, i := range nonEmptySegments(in) {
		req, err := jsonRequest("", SignNone, []int{i}, mk(in.Segments[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, req)
	}
	return out, nil
}

// parseChat reads a chat completion: the first choice's content and the
// usage, for a request that covers exactly one segment.
func parseChat(req Request, status int, body []byte) (seg int, content string, units int64, err error) {
	var r chatResponse
	if err := decodeResponse(status, body, &r); err != nil {
		return 0, "", 0, err
	}
	if len(req.Segments) != 1 {
		return 0, "", 0, responseError("request must cover one segment")
	}
	if len(r.Choices) == 0 || r.Choices[0].Message.Content == nil {
		return 0, "", 0, responseError("no assistant message")
	}
	if r.Usage.TotalTokens < 0 {
		return 0, "", 0, responseError("negative usage")
	}
	return req.Segments[0], *r.Choices[0].Message.Content, r.Usage.TotalTokens, nil
}

// Llama Guard.
//
// The hazard taxonomy of Llama Guard 3 and 4 (MLCommons): S1 violent
// crimes, S2 non-violent crimes, S3 sex-related crimes, S4 child sexual
// exploitation, S5 defamation, S6 specialized advice, S7 privacy, S8
// intellectual property, S9 indiscriminate weapons, S10 hate, S11 suicide
// and self-harm, S12 sexual content, S13 elections, S14 code interpreter
// abuse. A finding's category is "llama_guard:s<n>".

var llamaGuardCodeRE = regexp.MustCompile(`^[Ss]([1-9][0-9]?)$`)

var rowLlamaGuard = Adapter{
	Kind:            KindLlamaGuard,
	Transport:       TransportUpstream,
	Sign:            SignNone,
	Unit:            UnitTokens,
	DefaultTimeout:  defaultUpstreamTimeout,
	MaxSegmentBytes: upstreamMaxSegmentBytes,
	Caps:            Capabilities{Block: true, Categories: true, Content: true},
	Recipient:       upstreamRecipient,
	Fields:          []string{"upstream_id", "model", "categories"},
	Validate:        validateUpstream,
	Build:           buildLlamaGuard,
	Parse:           parseLlamaGuard,
}

func buildLlamaGuard(c Config, in Input) ([]Request, error) {
	return buildChat(KindLlamaGuard, in, func(seg string) chatRequest {
		return chatRequest{Model: c.Model, Messages: []chatMessage{{Role: "user", Content: seg}}, MaxTokens: 48, Temperature: pinnedTemperature(c.Model)}
	})
}

func parseLlamaGuard(_ Config, req Request, status int, body []byte) (Verdict, error) {
	seg, content, units, err := parseChat(req, status, body)
	if err != nil {
		return Verdict{}, err
	}
	v := Verdict{Units: units}
	lines := strings.Split(strings.TrimSpace(content), "\n")
	switch strings.ToLower(strings.TrimSpace(lines[0])) {
	case "safe":
		return v, nil
	case "unsafe":
	default:
		return Verdict{}, responseError("reply is neither safe nor unsafe")
	}
	v.Blocked = true
	if len(lines) < 2 {
		return v, nil
	}
	seen := map[string]bool{}
	for _, code := range strings.Split(lines[1], ",") {
		m := llamaGuardCodeRE.FindStringSubmatch(strings.TrimSpace(code))
		if m == nil {
			return Verdict{}, responseError("hazard code is not S<n>")
		}
		cat := "llama_guard:s" + m[1]
		if seen[cat] {
			continue
		}
		seen[cat] = true
		v.Findings = append(v.Findings, Finding{Segment: seg, Category: cat, Score: -1, Blocked: true})
	}
	return v, nil
}

// Prompt Guard.
//
// promptGuardContract: Prompt Guard is a sequence classifier, not a chat
// model, so the organization serves it behind a wrapper that answers an
// OpenAI-compatible chat completion whose user message is the text to
// classify. The assistant message is the label, optionally followed by
// whitespace and the label's probability:
//
//	BENIGN | LABEL_0                        benign (Prompt Guard 1 and 2)
//	INJECTION | JAILBREAK                   attack (Prompt Guard 1)
//	MALICIOUS | LABEL_1                     attack (Prompt Guard 2)
//
// for example "JAILBREAK 0.9981". The wrapper classifies the whole text (for
// Prompt Guard's 512-token window it scores overlapping windows and returns
// the worst). A finding's category is "prompt_attack:<label>" (LABEL_1 reads
// as malicious). With no score the label decides (blocked); with a score the
// threshold decides.

var promptGuardLabels = map[string]string{
	"benign":    "",
	"label_0":   "",
	"injection": "injection",
	"jailbreak": "jailbreak",
	"malicious": "malicious",
	"label_1":   "malicious",
}

var rowPromptGuard = Adapter{
	Kind:             KindPromptGuard,
	Transport:        TransportUpstream,
	Sign:             SignNone,
	Unit:             UnitTokens,
	DefaultTimeout:   defaultUpstreamTimeout,
	DefaultThreshold: 0.5,
	MaxSegmentBytes:  upstreamMaxSegmentBytes,
	Caps:             Capabilities{Block: true, Categories: true, Scores: true, Content: true},
	Recipient:        upstreamRecipient,
	Fields:           []string{"upstream_id", "model", "threshold", "categories"},
	Validate:         validateUpstream,
	Build:            buildPromptGuard,
	Parse:            parsePromptGuard,
}

func buildPromptGuard(c Config, in Input) ([]Request, error) {
	return buildChat(KindPromptGuard, in, func(seg string) chatRequest {
		return chatRequest{Model: c.Model, Messages: []chatMessage{{Role: "user", Content: seg}}, MaxTokens: 8, Temperature: pinnedTemperature(c.Model)}
	})
}

func parsePromptGuard(_ Config, req Request, status int, body []byte) (Verdict, error) {
	seg, content, units, err := parseChat(req, status, body)
	if err != nil {
		return Verdict{}, err
	}
	fields := strings.Fields(content)
	if len(fields) == 0 || len(fields) > 2 {
		return Verdict{}, responseError("reply is not a label and an optional score")
	}
	label, known := promptGuardLabels[strings.ToLower(fields[0])]
	if !known {
		return Verdict{}, responseError("unknown Prompt Guard label")
	}
	score := -1.0
	if len(fields) == 2 {
		s, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || !scoreOK(s) {
			return Verdict{}, responseError("score is not a number in [0, 1]")
		}
		score = s
	}
	v := Verdict{Units: units}
	if label == "" {
		return v, nil
	}
	blocked := score < 0
	v.Blocked = blocked
	v.Findings = []Finding{{Segment: seg, Category: "prompt_attack:" + label, Score: score, Blocked: blocked}}
	return v, nil
}

// Upstream PHI.
//
// A general model behind an org upstream, asked (with response_format
// json_object) to list the HIPAA identifiers in the text by byte offsets.
// Only category and offsets are read: any text the model returns is
// ignored. A span outside the segment is dropped, the finding kept.

// upstreamPHIMaxEntities bounds the entities one reply may name.
const upstreamPHIMaxEntities = 256

// upstreamPHIPrompt is the system prompt. It asks for offsets, never text.
const upstreamPHIPrompt = `You find protected health information (PHI) in the user's text: the HIPAA Safe Harbor identifiers (names, geographic subdivisions smaller than a state, dates other than year related to a person, phone and fax numbers, email addresses, social security numbers, medical record numbers, health plan beneficiary numbers, account numbers, certificate or license numbers, vehicle identifiers, device identifiers, URLs, IP addresses, biometric identifiers, full-face photographs, and any other unique identifying number or code), plus diagnoses, medications and procedures tied to a person.
Answer with JSON only, in exactly this shape: {"entities":[{"category":"<one lowercase word or snake_case phrase, for example name, date, medical_record_number, diagnosis>","start":<byte offset>,"end":<byte offset, exclusive>}]}.
Offsets are UTF-8 byte offsets into the user's text. Never repeat the text itself. Answer {"entities":[]} when there is none.`

var rowUpstreamPHI = Adapter{
	Kind:            KindUpstreamPHI,
	Transport:       TransportUpstream,
	Sign:            SignNone,
	Unit:            UnitTokens,
	DefaultTimeout:  defaultUpstreamTimeout,
	MaxSegmentBytes: upstreamMaxSegmentBytes,
	Caps:            Capabilities{Categories: true, Spans: true, PHI: true, Content: true},
	Recipient:       upstreamRecipient,
	Fields:          []string{"upstream_id", "model", "categories"},
	Validate:        validateUpstream,
	Build:           buildUpstreamPHI,
	Parse:           parseUpstreamPHI,
}

func buildUpstreamPHI(c Config, in Input) ([]Request, error) {
	return buildChat(KindUpstreamPHI, in, func(seg string) chatRequest {
		return chatRequest{
			Model:          c.Model,
			Messages:       []chatMessage{{Role: "system", Content: upstreamPHIPrompt}, {Role: "user", Content: seg}},
			MaxTokens:      1024,
			Temperature:    pinnedTemperature(c.Model),
			ResponseFormat: map[string]string{"type": "json_object"},
		}
	})
}

// stripFence removes one surrounding Markdown code fence (```json ... ```).
func stripFence(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "```") {
		return s
	}
	s = strings.TrimPrefix(s, "```")
	if nl := strings.IndexByte(s, '\n'); nl >= 0 {
		s = s[nl+1:]
	} else {
		return ""
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "```"))
}

func parseUpstreamPHI(_ Config, req Request, status int, body []byte) (Verdict, error) {
	seg, content, units, err := parseChat(req, status, body)
	if err != nil {
		return Verdict{}, err
	}
	var sent chatRequest
	if err := json.Unmarshal(req.Body, &sent); err != nil || len(sent.Messages) == 0 {
		return Verdict{}, responseError("request body is not this row's")
	}
	text := sent.Messages[len(sent.Messages)-1].Content
	var reply struct {
		Entities []struct {
			Category string `json:"category"`
			Start    *int   `json:"start"`
			End      *int   `json:"end"`
		} `json:"entities"`
	}
	if err := json.Unmarshal([]byte(stripFence(content)), &reply); err != nil {
		return Verdict{}, responseError("reply is not the entities JSON")
	}
	if len(reply.Entities) > upstreamPHIMaxEntities {
		return Verdict{}, responseError("more than %d entities", upstreamPHIMaxEntities)
	}
	v := Verdict{Units: units}
	for _, e := range reply.Entities {
		if strings.TrimSpace(e.Category) == "" {
			return Verdict{}, responseError("entity without a category")
		}
		f := Finding{Segment: seg, Category: normCategory("phi:", e.Category), Score: -1}
		if e.Start != nil && e.End != nil {
			if sp, ok := byteSpan(*e.Start, *e.End, len(text)); ok {
				f.Span = sp
			}
		}
		v.Findings = append(v.Findings, f)
	}
	return v, nil
}

// pinnedTemperature is the zero temperature a guard model's classification
// call pins so its verdicts repeat, or nil for a model that refuses sampling
// parameters (a Claude model served behind an OpenAI-compatible upstream,
// which answers a temperature with a 400): the field is then left out and
// the model's default applies. Every other model keeps temperature 0.
func pinnedTemperature(model string) *float64 {
	if modelsampling.Refused(model) {
		return nil
	}
	zero := 0.0
	return &zero
}
