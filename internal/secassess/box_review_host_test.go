package secassess

import (
	"encoding/json"
	"strings"
	"testing"
)

// The keys below are made up for the test; none is a real credential.
const (
	hostTestKey         = "sk-proj-AbCdEf0123456789GhIjKlMnOpQrStUvWx"
	hostTestNvidiaKey   = "nvapi-Zk3Jq9Lm0Pq2Rs4Tu6Vw8Xy1Za3Bc5Dd7Ee9Ff"
	hostTestPlaceholder = "bx-ph-0f1e2d3c4b5a69788796a5b4c3d2e1f0"
)

func TestBoxReviewHostMessageReadsTheShapesOfHostErrors(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"openai":       {`{"error":{"message":"Incorrect API key provided.","type":"invalid_request_error","code":"invalid_api_key"}}`, "Incorrect API key provided. (invalid_api_key)"},
		"nvidia":       {`{"status":403,"title":"Forbidden","detail":"Authorization failed"}`, "Forbidden: Authorization failed"},
		"fastapi":      {`{"detail":"Not authenticated"}`, "Not authenticated"},
		"fastapi list": {`{"detail":[{"loc":["body","model"],"msg":"field required","type":"missing"}]}`, "field required"},
		"error string": {`{"error":"model_not_found","error_description":"no such model"}`, "model_not_found: no such model"},
		"message":      {`{"message":"Rate limit reached"}`, "Rate limit reached"},
		"error list":   {`{"errors":[{"x":1}],"error":[{"message":"bad things"}]}`, "bad things"},
		"array":        {`[{"error":{"message":"inside an array"}}]`, "inside an array"},
		"plain text":   {"  Forbidden\n\nthe key has no access  ", "Forbidden the key has no access"},
		"html":         {"<html><head><style>p{}</style></head><body><h1>403 Forbidden</h1><script>x()</script></body></html>", "403 Forbidden"},
		"empty":        {"   ", ""},
		"json no text": {`{"status":403}`, `{"status":403}`},
	} {
		if got := BoxReviewHostMessage([]byte(c.body), hostTestPrefix); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestBoxReviewHostMessageIsCutAndOnOneLine(t *testing.T) {
	long := `{"error":{"message":"` + strings.Repeat("the host explains at length. ", 60) + `"}}`
	got := BoxReviewHostMessage([]byte(long), hostTestPrefix)
	if n := len([]rune(got)); n == 0 || n > BoxHostMessageMax {
		t.Errorf("length %d, want 1..%d", n, BoxHostMessageMax)
	}
	if got := BoxReviewHostMessage([]byte("line one\nline two\r\n\tline three\x00\x1b[31m red"), hostTestPrefix); strings.ContainsAny(got, "\n\r\t\x00\x1b") {
		t.Errorf("control characters kept: %q", got)
	}
	// A huge body is read only in part.
	if got := BoxReviewHostMessage([]byte(strings.Repeat("a b ", 1<<20)), hostTestPrefix); len(got) > BoxHostMessageMax {
		t.Errorf("a huge body gave %d bytes", len(got))
	}
}

// A host may quote what it received: the real key, a masked form of it, the node's
// placeholder or the header. None of it may come out.
func TestBoxReviewHostMessageNeverCarriesTheKeyOrThePlaceholder(t *testing.T) {
	bodies := map[string]string{
		"real key in the message": `{"error":{"message":"Incorrect API key provided: ` + hostTestKey + `. You can find your key at https://platform.example/keys."}}`,
		"nvidia key":              `{"detail":"Invalid token ` + hostTestNvidiaKey + ` for this account"}`,
		"masked key":              `{"error":{"message":"Incorrect API key provided: sk-proj-A***...WxYz. Check it."}}`,
		"masked with stars":       `{"error":{"message":"key sbo-w3-9***************30Zq is not valid"}}`,
		"ellipsis only":           `{"error":{"message":"key sk-pr...StUv was refused"}}`,
		"placeholder":             `{"error":{"message":"bad credential ` + hostTestPlaceholder + ` for api.example"}}`,
		"placeholder prefix":      `{"error":{"message":"unknown key bx-ph-"}}`,
		"bearer header":           `{"error":{"message":"Authorization: Bearer ` + hostTestKey + ` was refused"}}`,
		"plain text echo":         "401 Unauthorized: you sent Bearer " + hostTestNvidiaKey + " and it is wrong",
		"html echo":               "<p>Key <b>" + hostTestKey + "</b> refused</p>",
		"api_key assignment":      `{"error":"api_key=` + hostTestKey + ` rejected"}`,
		"opaque hex":              `{"error":{"message":"token 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 expired"}}`,
		"github pat":              `{"message":"Bad credentials ghp_` + `abcdefghijklmnopqrstuvwxyz0123456789"}`, // split: GitHub push protection on the public mirror
		"aws id":                  `{"message":"The security token AKIAIOSFODNN7EXAMPLE is invalid"}`,
	}
	for name, body := range bodies {
		got := BoxReviewHostMessage([]byte(body), hostTestPrefix)
		for _, bad := range []string{
			hostTestKey, hostTestNvidiaKey, hostTestPlaceholder, hostTestPrefix, "AbCdEf0123", "Zk3Jq9Lm0P", "sk-proj-A", "sbo-w3-9", "sk-pr...", "0f1e2d3c",
			"9f86d081884c", "ghp_abc", "AKIAIOSFODNN7", "***", "StUvWx",
		} {
			if strings.Contains(got, bad) {
				t.Errorf("%s: the excerpt carries %q: %q", name, bad, got)
			}
		}
		if got == "" {
			t.Errorf("%s: the excerpt is empty", name)
		}
	}
	// What the host said around the key stays, so the reason is still readable.
	got := BoxReviewHostMessage([]byte(`{"error":{"message":"Incorrect API key provided: `+hostTestKey+`. You can find your key in the dashboard.","code":"invalid_api_key"}}`), hostTestPrefix)
	if !strings.Contains(got, "Incorrect API key provided") || !strings.Contains(got, "invalid_api_key") {
		t.Errorf("the reason was lost: %q", got)
	}
}

func TestBoxReviewHostMessageLeavesOrdinaryWordsAlone(t *testing.T) {
	for _, s := range []string{
		"The model gpt-4o does not exist or you do not have access to it",
		"invalid_request_error: max_tokens is too large, got 4096 and the limit is 1024",
		"Rate limit reached for requests; retry in 20s",
		"Unauthorized: token expired",
	} {
		if got := BoxReviewHostMessage([]byte(s), hostTestPrefix); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestBoxReviewHostWords(t *testing.T) {
	for _, c := range []struct {
		status int
		msg    string
		want   string
	}{
		{401, "Incorrect API key", "The host answered HTTP 401 and said: Incorrect API key"},
		{403, "", "The host answered HTTP 403 and sent no message."},
		{0, "unreachable?", "The host said: unreachable?"},
		{200, "", ""},
		{0, "", ""},
	} {
		if got := BoxReviewHostWords(c.status, c.msg); got != c.want {
			t.Errorf("%d %q: %q, want %q", c.status, c.msg, got, c.want)
		}
	}
}

// The step keeps the host's words and the report shows them; the daemon's own redactor and this
// package's scrub both run again over a message that reaches the trust path.
func TestBoxAssembleReviewKeepsTheHostsReasonRedacted(t *testing.T) {
	raw := BoxStepRaw{
		Step: BoxReview, Ran: true, EngineReason: "model_key_refused",
		Review: &BoxReviewRaw{
			Provider: "nvidia", Host: "integrate.api.nvidia.com", Model: "nvidia/x", HTTP: 401, KeyIsPlaceholder: true,
			// A message that was not scrubbed on the way in (a record from elsewhere), and one the daemon's redactor knows.
			HostMessage: "Incorrect API key " + hostTestKey + " and DAEMON-SECRET-77 and " + hostTestPlaceholder,
		},
	}
	redact := func(s string) string { return strings.ReplaceAll(s, "DAEMON-SECRET-77", "[redacted]") }
	var res BoxStepResult
	res.Step = BoxReview
	assembleReview(&res, raw, redact)
	if res.Status != BoxStatusUnknown || res.Reason != "model_key_refused" || res.Review == nil {
		t.Fatalf("%+v", res)
	}
	m := res.Review.HostMessage
	for _, bad := range []string{hostTestKey, "DAEMON-SECRET-77", hostTestPlaceholder, "bx-ph-"} {
		if strings.Contains(m, bad) {
			t.Errorf("the kept message carries %q: %q", bad, m)
		}
	}
	if res.Review.HTTP != 401 || !strings.Contains(m, "Incorrect API key") {
		t.Errorf("%+v", res.Review)
	}
	// It survives the record's JSON round trip as the kept (redacted) text.
	data, _ := json.Marshal(res)
	if strings.Contains(string(data), hostTestKey) {
		t.Errorf("the record carries the key: %s", data)
	}

	// The report says why the host refused, in the review section, and still holds no key.
	doc := BoxDoc{RunID: "r1", Source: "folder", Steps: []BoxStepResult{res}}
	md := BoxReportMarkdown(doc, redact)
	for _, want := range []string{"The host answered HTTP 401 and said: Incorrect API key", "the model's host refused the key"} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
	for _, bad := range []string{hostTestKey, hostTestPlaceholder, "DAEMON-SECRET-77"} {
		if strings.Contains(md, bad) {
			t.Errorf("the report carries %q", bad)
		}
	}
}

// A review that was never refused keeps no host message and the report says nothing about one.
func TestBoxReportSaysNothingOfAHostMessageWhenThereWasNone(t *testing.T) {
	res := BoxStepResult{Step: BoxReview, Status: BoxStatusUnknown, Reason: "model_unreadable", Review: &BoxReviewResult{Provider: "nvidia", Host: "h", Model: "m", HTTP: 200}}
	md := BoxReportMarkdown(BoxDoc{RunID: "r1", Source: "folder", Steps: []BoxStepResult{res}}, func(s string) string { return s })
	if strings.Contains(md, "The host answered") || strings.Contains(md, "The host said") {
		t.Errorf("a host message was invented:\n%s", md)
	}
}
