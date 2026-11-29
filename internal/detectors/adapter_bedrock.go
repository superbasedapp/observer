package detectors

import "fmt"

// adapter_bedrock.go is the Amazon Bedrock ApplyGuardrail row.
//
// API: Amazon Bedrock Runtime ApplyGuardrail (service API version
// 2023-09-30; operation POST /guardrail/{guardrailIdentifier}/version/
// {guardrailVersion}/apply on bedrock-runtime.<region>.amazonaws.com, SigV4
// service name "bedrock").
//
// Segment attribution: ApplyGuardrail assesses the content items of one
// request together and returns no position for a finding. Every finding is
// reported once, on the first guard_content segment the request carried:
// repeating it on every covered segment would multiply counts and name
// segments that matched nothing, and the external criterion decides on the
// request as a whole. (Hits' whole-verdict rule, which does cover every
// segment, applies only to a bare intervention with no assessment.)
//
// Grounding: when Input.Grounding is set the request carries the
// grounding_source and query items, and source is OUTPUT: AWS documents the
// contextual grounding check over a model response, with the example
// request using source OUTPUT. A grounding finding's Score is 1 minus
// Bedrock's grounding (or relevance) score, so that, like every other
// finding, a higher score is worse and the threshold rule of Hits applies
// unchanged.

// Bedrock limits.
const (
	// bedrockMaxSegmentBytes bounds one guard_content item. A Bedrock text
	// unit is up to 1,000 characters and the default ApplyGuardrail
	// throughput quota is 25 text units per second per policy (AWS service
	// quotas, adjustable), so a larger item would be throttled on an
	// account with default quotas. Bytes bound characters from above.
	bedrockMaxSegmentBytes = 25000
	// bedrockMaxGroundingSourceBytes and bedrockMaxQueryBytes are the
	// contextual grounding limits AWS documents (grounding source 100,000
	// characters, query 1,000 characters).
	bedrockMaxGroundingSourceBytes = 100000
	bedrockMaxQueryBytes           = 1000
)

var rowBedrockGuardrail = Adapter{
	Kind:             KindBedrockGuardrail,
	Transport:        TransportVendorAWS,
	Sign:             SignSigV4,
	Unit:             UnitBedrockTextUnit,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: 0, // the guardrail's own thresholds decide; an admin threshold narrows grounding findings
	MaxSegmentBytes:  bedrockMaxSegmentBytes,
	Caps: Capabilities{
		Block:      true,
		Categories: true,
		Scores:     true, // grounding findings only
		Grounding:  true,
		PHI:        true, // sensitive information filters include health identifiers
		Batch:      true,
		Content:    true,
	},
	Recipient:  "Amazon Web Services: Amazon Bedrock Guardrails in the region you choose, under your AWS account",
	Fields:     []string{"region", "guardrail_id", "guardrail_version", "threshold", "categories"},
	Credential: []string{"access_key_id", "secret_access_key", "session_token"},
	Validate:   validateBedrock,
	Build:      buildBedrock,
	Parse:      parseBedrock,
}

func validateBedrock(c Config) error {
	if !regionRE.MatchString(c.Region) {
		return configError("region %q is not an AWS region (for example us-east-1)", c.Region)
	}
	if !guardrailIDRE.MatchString(c.GuardrailID) {
		return configError("guardrail_id must be the guardrail's id (lowercase letters and digits), not its ARN")
	}
	if !guardrailVersionRE.MatchString(c.GuardrailVersion) {
		return configError("guardrail_version must be a version number or DRAFT")
	}
	if c.AuthMode != "" {
		return configError("auth_mode does not apply to this detector")
	}
	return nil
}

type bedrockText struct {
	Text       string   `json:"text"`
	Qualifiers []string `json:"qualifiers"`
}

type bedrockContent struct {
	Text bedrockText `json:"text"`
}

type bedrockRequest struct {
	Source  string           `json:"source"`
	Content []bedrockContent `json:"content"`
}

func buildBedrock(c Config, in Input) ([]Request, error) {
	if err := checkBuild(KindBedrockGuardrail, bedrockMaxSegmentBytes, in); err != nil {
		return nil, err
	}
	segs := nonEmptySegments(in)
	if len(segs) == 0 {
		return nil, nil
	}
	body := bedrockRequest{Source: "INPUT"}
	if g := in.Grounding; g != nil {
		if g.Source == "" || len(g.Source) > bedrockMaxGroundingSourceBytes {
			return nil, fmt.Errorf("detectors: grounding source must be 1-%d bytes", bedrockMaxGroundingSourceBytes)
		}
		if len(g.Query) > bedrockMaxQueryBytes {
			return nil, fmt.Errorf("detectors: grounding query is over %d bytes", bedrockMaxQueryBytes)
		}
		body.Source = "OUTPUT"
		body.Content = append(body.Content, bedrockContent{Text: bedrockText{Text: g.Source, Qualifiers: []string{"grounding_source"}}})
		if g.Query != "" {
			body.Content = append(body.Content, bedrockContent{Text: bedrockText{Text: g.Query, Qualifiers: []string{"query"}}})
		}
	}
	for _, i := range segs {
		body.Content = append(body.Content, bedrockContent{Text: bedrockText{Text: in.Segments[i], Qualifiers: []string{"guard_content"}}})
	}
	u := "https://bedrock-runtime." + c.Region + ".amazonaws.com/guardrail/" + c.GuardrailID + "/version/" + c.GuardrailVersion + "/apply"
	req, err := jsonRequest(u, SignSigV4, segs, body)
	if err != nil {
		return nil, err
	}
	req.AWSService = "bedrock"
	req.AWSRegion = c.Region
	return []Request{req}, nil
}

// bedrockItem is the union of the assessment entries this row reads. The
// "match" (the matched text) and "regex" fields are never decoded.
type bedrockItem struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Action     string   `json:"action"`
	Detected   *bool    `json:"detected"`
	Threshold  *float64 `json:"threshold"`
	Score      *float64 `json:"score"`
	Confidence string   `json:"confidence"`
}

type bedrockResponse struct {
	Action string `json:"action"`
	Usage  struct {
		Topic                int64 `json:"topicPolicyUnits"`
		Content              int64 `json:"contentPolicyUnits"`
		Word                 int64 `json:"wordPolicyUnits"`
		SensitiveInformation int64 `json:"sensitiveInformationPolicyUnits"`
		ContextualGrounding  int64 `json:"contextualGroundingPolicyUnits"`
		AutomatedReasoning   int64 `json:"automatedReasoningPolicyUnits"`
	} `json:"usage"`
	Assessments []bedrockAssessment `json:"assessments"`
}

// bedrockAssessment is one entry of the response's assessments.
type bedrockAssessment struct {
	TopicPolicy *struct {
		Topics []bedrockItem `json:"topics"`
	} `json:"topicPolicy"`
	ContentPolicy *struct {
		Filters []bedrockItem `json:"filters"`
	} `json:"contentPolicy"`
	WordPolicy *struct {
		CustomWords      []bedrockItem `json:"customWords"`
		ManagedWordLists []bedrockItem `json:"managedWordLists"`
	} `json:"wordPolicy"`
	SensitiveInformationPolicy *struct {
		PIIEntities []bedrockItem `json:"piiEntities"`
		Regexes     []bedrockItem `json:"regexes"`
	} `json:"sensitiveInformationPolicy"`
	ContextualGroundingPolicy *struct {
		Filters []bedrockItem `json:"filters"`
	} `json:"contextualGroundingPolicy"`
}

// bedrockEntry is one unscored assessment entry with its category.
type bedrockEntry struct {
	cat string
	it  bedrockItem
}

// unscoredEntries collects the assessment's unscored entries (topic,
// content, word and sensitive-information policies) with their categories,
// in that order.
func (a bedrockAssessment) unscoredEntries() []bedrockEntry {
	var rows []bedrockEntry
	push := func(cat string, it bedrockItem) { rows = append(rows, bedrockEntry{cat, it}) }
	if p := a.TopicPolicy; p != nil {
		for _, it := range p.Topics {
			push(normCategory("topic:", it.Name), it)
		}
	}
	if p := a.ContentPolicy; p != nil {
		for _, it := range p.Filters {
			push(normCategory("content:", it.Type), it)
		}
	}
	if p := a.WordPolicy; p != nil {
		for _, it := range p.CustomWords {
			push("word:custom", it)
		}
		for _, it := range p.ManagedWordLists {
			push(normCategory("word:", it.Type), it)
		}
	}
	if p := a.SensitiveInformationPolicy; p != nil {
		for _, it := range p.PIIEntities {
			push(normCategory("pii:", it.Type), it)
		}
		for _, it := range p.Regexes {
			push(normCategory("regex:", it.Name), it)
		}
	}
	return rows
}

// bedrockBlocked is the per-finding block decision: Bedrock's BLOCKED
// action (ANONYMIZED and NONE are reported, not blocked).
func bedrockBlocked(action string) bool { return action == "BLOCKED" }

func parseBedrock(_ Config, req Request, status int, body []byte) (Verdict, error) {
	var r bedrockResponse
	if err := decodeResponse(status, body, &r); err != nil {
		return Verdict{}, err
	}
	switch r.Action {
	case "GUARDRAIL_INTERVENED", "NONE":
	default:
		return Verdict{}, responseError("unknown guardrail action")
	}
	seg, ok := segmentAt(req, 0)
	if !ok {
		return Verdict{}, responseError("request covers no segment")
	}
	v := Verdict{Blocked: r.Action == "GUARDRAIL_INTERVENED"}
	add := func(category string, score float64, action string) error {
		if len(v.Findings) >= maxFindingsPerResponse {
			return responseError("more than %d findings", maxFindingsPerResponse)
		}
		v.Findings = append(v.Findings, Finding{Segment: seg, Category: category, Score: score, Blocked: bedrockBlocked(action)})
		return nil
	}
	notDetected := func(it bedrockItem) bool { return it.Detected != nil && !*it.Detected }
	for _, a := range r.Assessments {
		for _, row := range a.unscoredEntries() {
			if notDetected(row.it) {
				continue
			}
			if err := add(row.cat, -1, row.it.Action); err != nil {
				return Verdict{}, err
			}
		}
		if p := a.ContextualGroundingPolicy; p != nil {
			for _, it := range p.Filters {
				if it.Score == nil || !scoreOK(*it.Score) {
					return Verdict{}, responseError("grounding filter without a score in [0, 1]")
				}
				below := it.Threshold != nil && *it.Score < *it.Threshold
				detected := bedrockBlocked(it.Action) || below || (it.Detected != nil && *it.Detected)
				if notDetected(it) || !detected {
					continue
				}
				if err := add(normCategory("grounding:", it.Type), 1-*it.Score, it.Action); err != nil {
					return Verdict{}, err
				}
			}
		}
	}
	u := r.Usage
	for _, n := range []int64{u.Topic, u.Content, u.Word, u.SensitiveInformation, u.ContextualGrounding, u.AutomatedReasoning} {
		if n < 0 {
			return Verdict{}, responseError("negative usage")
		}
		v.Units += n
	}
	return v, nil
}
