package secassess

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// box_review_host.go keeps what the model's host said when it refused a review's
// request: a short, safe excerpt of its error body (the JSON error message or detail,
// or the plain text), so a refusal says why. The review box's script never prints
// the body or the key (BoxReviewScript writes the body to a file this machine reads),
// and this excerpt is made here, on this machine, from that file.
//
// The excerpt must never carry the key. This machine never holds the key (the box
// sees a placeholder and the node swaps in the real value on the wire), but a host
// may quote what it received: the real key, a masked form of it ("sk-pr***...Zq"), or
// the placeholder. So the text is stripped of the placeholder, of masked key forms and
// of anything key-shaped before it is cut and kept, and the daemon's own redactor
// runs over it again when the record is built.

// BoxHostMessageMax is the most characters of the host's words a run keeps.
const BoxHostMessageMax = 300

// boxHostBodyMax is how much of the host's body is read for the excerpt.
const boxHostBodyMax = 16 << 10

var (
	// boxHostBearer matches a credential written after its scheme.
	boxHostBearer = regexp.MustCompile(`(?i)\b(bearer\s+|basic\s+|api[_-]?key\s*[:=]\s*|authorization\s*[:=]\s*)([A-Za-z0-9._~+/=-]{16,})`)
	// boxHostPrefixed are provider key forms by their well-known beginnings.
	boxHostPrefixed = regexp.MustCompile(`\b(?:sk|pk|rk|nvapi|gsk|xai|ghp|gho|ghu|ghs|ghr|github_pat|glpat|xox[abpr]|hf|r8|AKIA|ASIA|AIza)[_-]?[A-Za-z0-9_-]{8,}`)
	// boxHostOpaque is a long run of key characters: a base64 or hex blob, a token.
	boxHostOpaque = regexp.MustCompile(`[A-Za-z0-9+/_=-]{24,}`)
	// boxHostTags strips markup from a body that is a web page.
	boxHostTags = regexp.MustCompile(`(?s)<(?:script|style)\b.*?</(?:script|style)>|<[^>]*>`)
)

// BoxReviewHostMessage returns a short, safe excerpt of a host's error body: the
// JSON error message or detail when the body is JSON, the plain text otherwise, with
// the placeholder, masked key forms and anything key-shaped replaced, on one line and
// cut to BoxHostMessageMax characters. It returns "" when the body says nothing.
func BoxReviewHostMessage(body []byte, placeholderPrefix string) string {
	if len(body) > boxHostBodyMax {
		body = body[:boxHostBodyMax]
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		return ""
	}
	if msg, ok := boxHostJSONMessage(text); ok {
		text = msg
	} else if strings.HasPrefix(text, "<") {
		text = boxHostTags.ReplaceAllString(text, " ")
	}
	return BoxReviewCut(CleanText(BoxReviewScrubKeyShapes(text, placeholderPrefix), BoxHostMessageMax+3), BoxHostMessageMax)
}

// BoxReviewScrubKeyShapes replaces what could be a key in s: the sandbox's placeholder
// (placeholderPrefix is what it puts in a box for a secret it keeps bound to a host),
// a masked key (a word with *** or ... or an ellipsis inside it), a credential after
// its scheme, a provider's key form and any long opaque run of key characters. It is
// the redaction of a host's words, which may quote what it received.
func BoxReviewScrubKeyShapes(s, placeholderPrefix string) string {
	if boxPlaceholderPrefix.MatchString(placeholderPrefix) {
		ph := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(placeholderPrefix) + `[A-Za-z0-9._~+/=-]*`)
		s = ph.ReplaceAllString(s, "[placeholder]")
	}
	s = boxHostBearer.ReplaceAllString(s, "${1}[key]")
	s = boxHostMasked(s)
	s = boxHostPrefixed.ReplaceAllString(s, "[key]")
	s = boxHostOpaqueRedact(s)
	return s
}

// boxHostMasked replaces each whitespace-delimited word that holds a mask ("***", "...",
// an ellipsis) between key characters: hosts quote a key as its first and last
// characters around a mask.
func boxHostMasked(s string) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return s
	}
	for i, w := range words {
		core := strings.Trim(w, `.,;:!?()[]{}<>"'`)
		if !strings.ContainsAny(core, "*…") && !strings.Contains(core, "...") {
			continue
		}
		alnum := 0
		for _, r := range core {
			if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
				alnum++
			}
		}
		if alnum >= 2 && len(core) >= 6 {
			words[i] = strings.Replace(w, core, "[key]", 1)
		}
	}
	return strings.Join(words, " ")
}

// boxHostOpaqueRedact replaces a long run of key characters that mixes letters and
// digits (or is very long): a plain long word or an identifier is left.
func boxHostOpaqueRedact(s string) string {
	return boxHostOpaque.ReplaceAllStringFunc(s, func(m string) string {
		var digit, letter bool
		for _, r := range m {
			switch {
			case r >= '0' && r <= '9':
				digit = true
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
				letter = true
			}
		}
		if (digit && letter) || len(m) >= 40 {
			return "[key]"
		}
		return m
	})
}

// boxHostJSONMessage reads the words out of a JSON error body: the shapes of the
// OpenAI-compatible hosts ({"error":{"message":...,"code":...}}), of FastAPI-style
// hosts ({"detail":...}, a string or a list of {"msg":...}), of RFC 9457 problem
// bodies ({"title":...,"detail":...}) and of plain {"message":...} or {"error":"..."}.
func boxHostJSONMessage(text string) (string, bool) {
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return "", false
	}
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		return "", false
	}
	if arr, ok := v.([]any); ok && len(arr) > 0 {
		v = arr[0]
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", false
	}
	var parts []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, p := range parts {
			if strings.EqualFold(p, s) {
				return
			}
		}
		parts = append(parts, s)
	}
	str := func(x any) string {
		switch t := x.(type) {
		case string:
			return t
		case float64:
			return strconv.FormatFloat(t, 'f', -1, 64)
		}
		return ""
	}
	readError := func(e map[string]any) {
		add(str(e["message"]))
		add(str(e["detail"]))
		add(str(e["msg"]))
		for _, k := range []string{"code", "type", "status"} {
			if s := str(e[k]); s != "" && len(s) <= 60 && len(parts) > 0 {
				parts[len(parts)-1] += " (" + s + ")"
				break
			}
		}
	}
	switch e := m["error"].(type) {
	case map[string]any:
		readError(e)
	case string:
		add(e)
		add(str(m["error_description"]))
		add(str(m["message"]))
	case []any:
		for _, x := range e {
			if em, ok := x.(map[string]any); ok {
				readError(em)
			}
		}
	}
	if len(parts) == 0 {
		add(str(m["title"]))
		switch d := m["detail"].(type) {
		case string:
			add(d)
		case []any:
			for i, x := range d {
				if i >= 3 {
					break
				}
				switch t := x.(type) {
				case string:
					add(t)
				case map[string]any:
					add(str(t["msg"]))
				}
			}
		}
		add(str(m["message"]))
		add(str(m["error_message"]))
		add(str(m["msg"]))
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, ": "), true
}

// BoxReviewHostWords says what the host answered, in one sentence: "The host answered
// HTTP 401 and said: ...". It returns "" when there is no word of the host's to show.
func BoxReviewHostWords(status int, msg string) string {
	switch {
	case msg == "" && (status <= 0 || status < 400):
		return ""
	case msg == "":
		return "The host answered HTTP " + strconv.Itoa(status) + " and sent no message."
	case status <= 0:
		return "The host said: " + msg
	}
	return "The host answered HTTP " + strconv.Itoa(status) + " and said: " + msg
}
