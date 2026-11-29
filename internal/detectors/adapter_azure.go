package detectors

import (
	"encoding/json"
	"strconv"
)

// adapter_azure.go holds the two Azure rows: Azure AI Content Safety
// text:analyze and Azure AI Language PII entity recognition in the health
// domain. Both reach the customer's own Azure resource endpoint (a
// customer-URL transport) with a resource key or a managed-identity token
// for the Cognitive Services resource.

// azureCognitiveResource is the managed-identity token resource of both
// Azure rows.
const azureCognitiveResource = "https://cognitiveservices.azure.com"

// Azure AI Content Safety.
//
// API: text:analyze, api-version 2024-09-01 (GA). One request per segment
// (the operation takes one text). Severity with outputType
// FourSeverityLevels is 0, 2, 4 or 6; Score is severity / 6, so the default
// threshold 0.33 counts severity 2 (low) and above.
const (
	azureContentSafetyAPIVersion = "2024-09-01"
	// azureContentSafetyMaxBytes is the documented 10,000-character limit of
	// one text:analyze request; bytes bound characters from above.
	azureContentSafetyMaxBytes = 10000
)

var rowAzureContentSafety = Adapter{
	Kind:             KindAzureContentSafety,
	Transport:        TransportCustomerURL,
	Sign:             SignAzureKey,
	Unit:             UnitAzureTextRecord,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: 0.33,
	MaxSegmentBytes:  azureContentSafetyMaxBytes,
	Caps:             Capabilities{Categories: true, Scores: true, Content: true},
	Recipient:        "Microsoft Azure: the Azure AI Content Safety resource you name, under your Azure subscription",
	Fields:           []string{"endpoint", "auth_mode", "threshold", "categories"},
	AuthModes:        []string{AuthModeKey, AuthModeManagedIdentity},
	Credential:       []string{"api_key"},
	Validate:         validateAzure,
	Build:            buildAzureContentSafety,
	Parse:            parseAzureContentSafety,
}

type azureContentSafetyRequest struct {
	Text       string   `json:"text"`
	Categories []string `json:"categories"`
	OutputType string   `json:"outputType"`
}

func buildAzureContentSafety(c Config, in Input) ([]Request, error) {
	if err := checkBuild(KindAzureContentSafety, azureContentSafetyMaxBytes, in); err != nil {
		return nil, err
	}
	base, sign, err := azureTarget(c)
	if err != nil {
		return nil, err
	}
	u := base + "/contentsafety/text:analyze?api-version=" + azureContentSafetyAPIVersion
	var out []Request
	for _, i := range nonEmptySegments(in) {
		req, err := jsonRequest(u, sign, []int{i}, azureContentSafetyRequest{
			Text:       in.Segments[i],
			Categories: []string{"Hate", "SelfHarm", "Sexual", "Violence"},
			OutputType: "FourSeverityLevels",
		})
		if err != nil {
			return nil, err
		}
		req.AzureResource = azureCognitiveResource
		out = append(out, req)
	}
	return out, nil
}

type azureContentSafetyResponse struct {
	CategoriesAnalysis []struct {
		Category string `json:"category"`
		Severity *int   `json:"severity"`
	} `json:"categoriesAnalysis"`
}

func parseAzureContentSafety(_ Config, req Request, status int, body []byte) (Verdict, error) {
	var r azureContentSafetyResponse
	if err := decodeResponse(status, body, &r); err != nil {
		return Verdict{}, err
	}
	seg, ok := segmentAt(req, 0)
	if !ok || len(req.Segments) != 1 {
		return Verdict{}, responseError("request must cover one segment")
	}
	if len(r.CategoriesAnalysis) > maxFindingsPerResponse {
		return Verdict{}, responseError("more than %d findings", maxFindingsPerResponse)
	}
	var v Verdict
	for _, a := range r.CategoriesAnalysis {
		if a.Severity == nil || *a.Severity < 0 || *a.Severity > 7 {
			return Verdict{}, responseError("category severity outside 0-7")
		}
		score := float64(*a.Severity) / 6
		if score > 1 {
			score = 1
		}
		v.Findings = append(v.Findings, Finding{Segment: seg, Category: normCategory("", a.Category), Score: score})
	}
	var sent azureContentSafetyRequest
	if err := json.Unmarshal(req.Body, &sent); err != nil {
		return Verdict{}, responseError("request body is not this row's")
	}
	v.Units = textRecords(sent.Text)
	return v, nil
}

// Azure AI Language PII, health domain.
//
// API: language/:analyze-text, api-version 2023-04-01 (GA), kind
// PiiEntityRecognition with parameters.domain "phi". Synchronous limits
// (Azure AI Language data limits): at most 5 documents per request and
// 5,120 characters per document. Offsets are requested in Unicode code
// points (stringIndexType UnicodeCodePoint) and converted to byte offsets
// into the segment; an out-of-range span is dropped, the finding kept.
const (
	azureLanguageAPIVersion = "2023-04-01"
	azureLanguageMaxDocs    = 5
	// azureLanguageMaxBytes: 5,120 characters per document; bytes bound
	// code points from above.
	azureLanguageMaxBytes = 5120
)

var rowAzureLanguagePHI = Adapter{
	Kind:             KindAzureLanguagePHI,
	Transport:        TransportCustomerURL,
	Sign:             SignAzureKey,
	Unit:             UnitAzureTextRecord,
	DefaultTimeout:   defaultVendorTimeout,
	DefaultThreshold: 0.8,
	MaxSegmentBytes:  azureLanguageMaxBytes,
	Caps:             Capabilities{Categories: true, Scores: true, Spans: true, PHI: true, Batch: true, Content: true},
	Recipient:        "Microsoft Azure: the Azure AI Language resource you name, under your Azure subscription",
	Fields:           []string{"endpoint", "auth_mode", "threshold", "categories"},
	AuthModes:        []string{AuthModeKey, AuthModeManagedIdentity},
	Credential:       []string{"api_key"},
	Validate:         validateAzure,
	Build:            buildAzureLanguagePHI,
	Parse:            parseAzureLanguagePHI,
}

type azureLanguageDoc struct {
	ID       string `json:"id"`
	Language string `json:"language"`
	Text     string `json:"text"`
}

type azureLanguageRequest struct {
	Kind       string `json:"kind"`
	Parameters struct {
		Domain          string `json:"domain"`
		ModelVersion    string `json:"modelVersion"`
		StringIndexType string `json:"stringIndexType"`
	} `json:"parameters"`
	AnalysisInput struct {
		Documents []azureLanguageDoc `json:"documents"`
	} `json:"analysisInput"`
}

func buildAzureLanguagePHI(c Config, in Input) ([]Request, error) {
	if err := checkBuild(KindAzureLanguagePHI, azureLanguageMaxBytes, in); err != nil {
		return nil, err
	}
	base, sign, err := azureTarget(c)
	if err != nil {
		return nil, err
	}
	u := base + "/language/:analyze-text?api-version=" + azureLanguageAPIVersion
	segs := nonEmptySegments(in)
	var out []Request
	for len(segs) > 0 {
		n := min(len(segs), azureLanguageMaxDocs)
		chunk := segs[:n]
		segs = segs[n:]
		var body azureLanguageRequest
		body.Kind = "PiiEntityRecognition"
		body.Parameters.Domain = "phi"
		body.Parameters.ModelVersion = "latest"
		body.Parameters.StringIndexType = "UnicodeCodePoint"
		for _, i := range chunk {
			body.AnalysisInput.Documents = append(body.AnalysisInput.Documents, azureLanguageDoc{ID: strconv.Itoa(i), Language: "en", Text: in.Segments[i]})
		}
		req, err := jsonRequest(u, sign, chunk, body)
		if err != nil {
			return nil, err
		}
		req.AzureResource = azureCognitiveResource
		out = append(out, req)
	}
	return out, nil
}

// azureLanguageResponse reads ids, categories, offsets and scores only: the
// entity "text" and the document "redactedText" are never decoded.
type azureLanguageResponse struct {
	Results struct {
		Documents []struct {
			ID       string `json:"id"`
			Entities []struct {
				Category        string   `json:"category"`
				Offset          *int     `json:"offset"`
				Length          *int     `json:"length"`
				ConfidenceScore *float64 `json:"confidenceScore"`
			} `json:"entities"`
		} `json:"documents"`
		Errors []json.RawMessage `json:"errors"`
	} `json:"results"`
}

func parseAzureLanguagePHI(_ Config, req Request, status int, body []byte) (Verdict, error) {
	var r azureLanguageResponse
	if err := decodeResponse(status, body, &r); err != nil {
		return Verdict{}, err
	}
	if len(r.Results.Errors) > 0 {
		return Verdict{}, responseError("%d document(s) failed", len(r.Results.Errors))
	}
	var sent azureLanguageRequest
	if err := json.Unmarshal(req.Body, &sent); err != nil {
		return Verdict{}, responseError("request body is not this row's")
	}
	texts := map[string]string{}
	var v Verdict
	for _, d := range sent.AnalysisInput.Documents {
		texts[d.ID] = d.Text
		v.Units += textRecords(d.Text)
	}
	covered := map[int]bool{}
	for _, s := range req.Segments {
		covered[s] = true
	}
	for _, d := range r.Results.Documents {
		seg, err := strconv.Atoi(d.ID)
		text, sentDoc := texts[d.ID]
		if err != nil || !covered[seg] || !sentDoc {
			return Verdict{}, responseError("document id is not one this request sent")
		}
		for _, e := range d.Entities {
			if len(v.Findings) >= maxFindingsPerResponse {
				return Verdict{}, responseError("more than %d findings", maxFindingsPerResponse)
			}
			score := -1.0
			if e.ConfidenceScore != nil {
				if !scoreOK(*e.ConfidenceScore) {
					return Verdict{}, responseError("confidence score outside [0, 1]")
				}
				score = *e.ConfidenceScore
			}
			f := Finding{Segment: seg, Category: normCategory("phi:", e.Category), Score: score}
			if e.Offset != nil && e.Length != nil {
				if sp, ok := codePointSpan(text, *e.Offset, *e.Length); ok {
					f.Span = sp
				}
			}
			v.Findings = append(v.Findings, f)
		}
	}
	return v, nil
}
