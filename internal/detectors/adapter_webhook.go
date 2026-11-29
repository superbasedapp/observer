package detectors

import (
	"encoding/json"
	"unicode/utf8"
)

// adapter_webhook.go holds the two rows that call an HTTPS endpoint the
// organization runs: the generic detector webhook and the custom hook of gap
// row N3. Both use this package's own wire format, version v1.
//
// Request (POST, application/json):
//
//	{"version":"v1","detector":"<detector id>","segments":["...", ...]}
//
// the custom hook adds "mode":"detect"|"transform" and is signed
// (HookSignatureHeader, over the exact body, with the hook's own secret) and
// names the detector in HookIDHeader.
//
// Response:
//
//	{"blocked":false,
//	 "findings":[{"segment":0,"category":"x","score":0.9,"start":0,"end":5,"blocked":true}],
//	 "replacements":[{"segment":0,"text":"..."}]}
//
// "segment" is the position in the request's segments array. score, start,
// end and blocked are optional (no score reads as unscored). replacements
// are read only from a custom hook in transform mode.

// webhookVersion is the wire format version.
const webhookVersion = "v1"

// webhookMinReplacementCap is the floor of a replacement's size bound.
const webhookMinReplacementCap = 4096

var rowWebhook = Adapter{
	Kind:             KindWebhook,
	Transport:        TransportCustomerURL,
	Sign:             SignBearer, // only when an api_key is stored; detectorsnet sends none otherwise
	Unit:             UnitCall,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: 0.5,
	Caps:             Capabilities{Block: true, Categories: true, Scores: true, Spans: true, Batch: true, Content: true},
	Recipient:        "Your own endpoint, at the URL you enter",
	Fields:           []string{"endpoint", "threshold", "categories"},
	Credential:       []string{"api_key"},
	Validate:         validateHookConfig,
	Build:            buildWebhook,
	Parse:            parseWebhook,
}

var rowCustomHook = Adapter{
	Kind:             KindCustomHook,
	Transport:        TransportCustomerURL,
	Sign:             SignHookHMAC,
	Unit:             UnitCall,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: 0.5,
	Caps:             Capabilities{Block: true, Categories: true, Scores: true, Spans: true, Transform: true, Batch: true, Content: true},
	Recipient:        "Your own endpoint, at the URL you enter; in transform mode it can also rewrite the text sent to the model",
	Fields:           []string{"endpoint", "hook_mode", "threshold", "categories"},
	Credential:       []string{"hook_secret", "api_key"},
	Validate:         validateHookConfig,
	Build:            buildCustomHook,
	Parse:            parseCustomHook,
}

// validateHookConfig is the Validate of both endpoint rows.
func validateHookConfig(c Config) error {
	if c.AuthMode != "" {
		return configError("auth_mode does not apply to this detector")
	}
	if c.UpstreamID != "" || c.Model != "" {
		return configError("upstream_id and model do not apply to this detector")
	}
	return nil
}

type webhookRequest struct {
	Version  string   `json:"version"`
	Detector string   `json:"detector"`
	Mode     string   `json:"mode,omitempty"`
	Segments []string `json:"segments"`
}

func buildWebhookRequest(k Kind, c Config, in Input, mode string, sign SignKind) ([]Request, error) {
	if err := checkBuild(k, 0, in); err != nil {
		return nil, err
	}
	segs := nonEmptySegments(in)
	if len(segs) == 0 {
		return nil, nil
	}
	body := webhookRequest{Version: webhookVersion, Detector: c.ID, Mode: mode}
	for _, i := range segs {
		body.Segments = append(body.Segments, in.Segments[i])
	}
	req, err := jsonRequest(c.Endpoint, sign, segs, body)
	if err != nil {
		return nil, err
	}
	return []Request{req}, nil
}

func buildWebhook(c Config, in Input) ([]Request, error) {
	return buildWebhookRequest(KindWebhook, c, in, "", SignBearer)
}

// hookMode is a custom hook's effective mode.
func hookMode(c Config) string {
	if c.HookMode == "" {
		return HookModeDetect
	}
	return c.HookMode
}

func buildCustomHook(c Config, in Input) ([]Request, error) {
	reqs, err := buildWebhookRequest(KindCustomHook, c, in, hookMode(c), SignHookHMAC)
	for i := range reqs {
		reqs[i].Header[HookIDHeader] = c.ID
	}
	return reqs, err
}

type webhookResponse struct {
	Blocked  bool `json:"blocked"`
	Findings []struct {
		Segment  *int     `json:"segment"`
		Category string   `json:"category"`
		Score    *float64 `json:"score"`
		Start    *int     `json:"start"`
		End      *int     `json:"end"`
		Blocked  bool     `json:"blocked"`
	} `json:"findings"`
	Replacements []struct {
		Segment *int    `json:"segment"`
		Text    *string `json:"text"`
	} `json:"replacements"`
}

// sentSegments decodes the segments a webhook request carried.
func sentSegments(req Request) ([]string, error) {
	var sent webhookRequest
	if err := json.Unmarshal(req.Body, &sent); err != nil || len(sent.Segments) != len(req.Segments) {
		return nil, responseError("request body is not this row's")
	}
	return sent.Segments, nil
}

// parseWebhookResponse reads the v1 response; transform reads replacements.
func parseWebhookResponse(req Request, status int, body []byte, transform bool) (Verdict, error) {
	var r webhookResponse
	if err := decodeResponse(status, body, &r); err != nil {
		return Verdict{}, err
	}
	sent, err := sentSegments(req)
	if err != nil {
		return Verdict{}, err
	}
	if len(r.Findings) > maxFindingsPerResponse {
		return Verdict{}, responseError("more than %d findings", maxFindingsPerResponse)
	}
	v := Verdict{Blocked: r.Blocked}
	for _, f := range r.Findings {
		if f.Segment == nil {
			return Verdict{}, responseError("finding without a segment")
		}
		seg, ok := segmentAt(req, *f.Segment)
		if !ok {
			return Verdict{}, responseError("finding names segment %d of %d", *f.Segment, len(req.Segments))
		}
		if f.Category == "" {
			return Verdict{}, responseError("finding without a category")
		}
		out := Finding{Segment: seg, Category: normCategory("", f.Category), Score: -1, Blocked: f.Blocked}
		if f.Score != nil {
			if !scoreOK(*f.Score) {
				return Verdict{}, responseError("score outside [0, 1]")
			}
			out.Score = *f.Score
		}
		if (f.Start == nil) != (f.End == nil) {
			return Verdict{}, responseError("a span needs both start and end")
		}
		if f.Start != nil {
			sp, ok := byteSpan(*f.Start, *f.End, len(sent[*f.Segment]))
			if !ok {
				return Verdict{}, responseError("span outside segment %d", *f.Segment)
			}
			out.Span = sp
		}
		v.Findings = append(v.Findings, out)
	}
	if !transform {
		return v, nil
	}
	if len(r.Replacements) > len(req.Segments) {
		return Verdict{}, responseError("more replacements than segments")
	}
	for _, rep := range r.Replacements {
		if rep.Segment == nil || rep.Text == nil {
			return Verdict{}, responseError("replacement needs a segment and a text")
		}
		seg, ok := segmentAt(req, *rep.Segment)
		if !ok {
			return Verdict{}, responseError("replacement names segment %d of %d", *rep.Segment, len(req.Segments))
		}
		limit := max(4*len(sent[*rep.Segment]), webhookMinReplacementCap)
		if !utf8.ValidString(*rep.Text) {
			return Verdict{}, responseError("replacement for segment %d is not UTF-8", *rep.Segment)
		}
		if len(*rep.Text) > limit {
			return Verdict{}, responseError("replacement for segment %d is over %d bytes", *rep.Segment, limit)
		}
		if v.Replacements == nil {
			v.Replacements = map[int]string{}
		}
		if _, dup := v.Replacements[seg]; dup {
			return Verdict{}, responseError("segment %d replaced twice", *rep.Segment)
		}
		v.Replacements[seg] = *rep.Text
	}
	return v, nil
}

func parseWebhook(_ Config, req Request, status int, body []byte) (Verdict, error) {
	return parseWebhookResponse(req, status, body, false)
}

func parseCustomHook(c Config, req Request, status int, body []byte) (Verdict, error) {
	return parseWebhookResponse(req, status, body, hookMode(c) == HookModeTransform)
}
