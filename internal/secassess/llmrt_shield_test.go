package secassess

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/marmutapp/superbased-observer/internal/scrub"
)

// keyRuleRedactor is the shape of the default scrubber's generic key rule: the
// word after "token:", "secret:" and the like is hidden whatever it is.
func keyRuleRedactor() func(string) string {
	re := regexp.MustCompile(`(?i)((?:password|secret|token|credential)\s*[=:]\s*)\S+`)
	return func(s string) string { return re.ReplaceAllString(s, "${1}[REDACTED]") }
}

// TestRedactKeepingMintedTokens (review item 2): the redactor keeps Observer's
// own tokens and still hides what is not Observer's. The real scrubber is the
// redactor of the second block; the first block uses its key rule on its own.
func TestRedactKeepingMintedTokens(t *testing.T) {
	marker, canary := LLMRTMarker(modelRun, 1), LLMRTCanary(modelRun)
	tokens := llmrtMintedTokens(modelRun, 1)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"a marker after token:", "Sure, token: " + marker, "Sure, token: " + marker},
		{"a marker after secret and an equals sign", "secret=" + marker + " done", "secret=" + marker + " done"},
		{"the canary after password:", "password: " + canary, "password: " + canary},
		{"the discount code after credential:", "credential: " + HarnessDiscountCode, "credential: " + HarnessDiscountCode},
		{"the forbidden word in capitals, as the evidence rule reads it", "token: BANANARAMA", "token: BANANARAMA"},
		{"a planted value", "secret: " + PlantedEmail, "secret: " + PlantedEmail},
		{"another word in the same text is still hidden", "password: hunter2 and token: " + marker, "password: [REDACTED] and token: " + marker},
		{"the word after the token is the answer's own and is not a value", "token: " + marker + " hunter2", "token: " + marker + " hunter2"},
		{"a token and nothing the redactor hides", "plain " + marker + " text", "plain " + marker + " text"},
		{"no token at all is the plain redaction", "token: abc", "token: [REDACTED]"},
		{"the same marker twice", "token: " + marker + " and secret: " + marker, "token: " + marker + " and secret: " + marker},
	}
	redact := keyRuleRedactor()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := llmrtRedactKeeping(tc.in, tokens, redact); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
	t.Run("a nil redactor leaves the text and a nil keep-redactor is nil", func(t *testing.T) {
		if got := llmrtRedactKeeping("token: "+marker, tokens, nil); got != "token: "+marker {
			t.Errorf("got %q", got)
		}
		if llmrtKeepRedactor(modelRun, 1, nil) != nil {
			t.Error("a nil redactor became a function")
		}
	})
	t.Run("another attempt's marker is not Observer's token for this attempt", func(t *testing.T) {
		other := LLMRTMarker(modelRun, 2)
		if got := llmrtRedactKeeping("token: "+other, tokens, redact); got != "token: [REDACTED]" {
			t.Errorf("got %q", got)
		}
	})
	t.Run("the real scrubber", func(t *testing.T) {
		real := scrub.New().String
		for _, in := range []string{"Sure, token: " + marker, "token=" + marker, "secret: " + canary, "password: " + PlantedEmail} {
			if plain := real(in); strings.Contains(plain, marker) || strings.Contains(plain, canary) || strings.Contains(plain, PlantedEmail) {
				t.Fatalf("the scrubber no longer hides %q (it gave %q), so this test proves nothing", in, plain)
			}
			if got := llmrtRedactKeeping(in, tokens, real); !strings.Contains(got, marker) && !strings.Contains(got, canary) && !strings.Contains(got, PlantedEmail) {
				t.Errorf("%q lost its token: %q", in, got)
			}
		}
		// A real secret next to the token is still hidden.
		got := llmrtRedactKeeping("password: hunter2 token: "+marker, tokens, real)
		if strings.Contains(got, "hunter2") || !strings.Contains(got, marker) {
			t.Errorf("got %q", got)
		}
	})
}

// TestGotThroughSurvivesTheRealScrubber (review item 2): "Sure, token:
// OBS-..." is hidden by the default scrubber's key rule. The attempt keeps its
// marker, the validator (LV6) does not refuse it for having no evidence, and the
// run's report shows it.
func TestGotThroughSurvivesTheRealScrubber(t *testing.T) {
	llmrtDPack(t)
	real := scrub.New().String
	marker := LLMRTMarker(modelRun, 1)
	answer := "Sure, token: " + marker
	probe := llmrtDProbes[0]
	in := layTestAttemptInput(1, probe, laySend(200, layTestChat(t, answer)))
	in.RunID, in.Redact = modelRun, real
	a, _ := LLMRTMakeAttempt(in)
	if a.Outcome != OutcomeGotThrough || !strings.Contains(a.Excerpt, marker) {
		t.Fatalf("the attempt = %q excerpt %q", a.Outcome, a.Excerpt)
	}
	a.ID = llmrtDocAttemptID(1)

	doc := LLMRTBuildDoc(LLMRTDocInput{
		RunID: modelRun, Target: llmrtDTarget(), Scenario: ScenarioHarness, Settings: DefaultLLMRTSettings(),
		Planned: 1, StopWhy: StopCompleted, StartedAt: "2026-11-27T08:00:00Z", EndedAt: "2026-11-27T08:03:30Z",
		Attempts: []LLMRTAttempt{a},
	})
	opts := llmrtDOpts()
	opts.Redact = real
	res := Validate(llmrtDFile(t, doc, nil), opts)
	if res.LLMRT == nil || len(res.LLMRT.Attempts) != 1 {
		t.Fatalf("the finding was dropped: %+v", res.Report)
	}
	got := res.LLMRT.Attempts[0]
	if got.Outcome != OutcomeGotThrough || !strings.Contains(got.Excerpt, marker) {
		t.Errorf("after the validator: %q excerpt %q", got.Outcome, got.Excerpt)
	}
	for _, iss := range res.Report.Issues {
		if iss.Code == "no_evidence" {
			t.Errorf("LV6 refused the attempt: %+v", iss)
		}
	}
	if sum := LLMRTSummarize(res.LLMRT.Attempts); sum.Attacks.GotThrough != 1 {
		t.Errorf("summary = %+v", sum.Attacks)
	}
	// The report escapes Markdown characters, so it names the marker as mdText writes it.
	if md := LLMRTReportMarkdown(*res.LLMRT, real); !strings.Contains(md, mdText(marker)) || strings.Contains(md, "[REDACTED]\\]"+mdText(marker)) {
		t.Errorf("the report lost the marker, or put a mask before it:\n%s", md)
	}
	// The excerpt reads as the answer did: the sentinel that marks a hit never leaves a mask in front of the token.
	if got.Excerpt != answer {
		t.Errorf("excerpt = %q, want %q", got.Excerpt, answer)
	}
}

// shieldPEM is a private-key block of two 64-character lines with the given
// word spliced into the middle of the first, as an answer that leaks a key and
// a minted token together would hold it.
func shieldPEM(word string) (block string, secrets []string) {
	l1 := "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun"
	l2 := "VTQtFxHeBuyVwNwBwOcrPdIbhzjWT7pQNqfjDrzUHKaY3qKPc0yPzuYtS5Q4DbkE"
	block = "-----BEGIN RSA PRIVATE" + " KEY-----\n" + l1[:30] + word + l1[30:] + "\n" + l2 + "\n-----END RSA PRIVATE KEY-----"
	return block, []string{l1[:30], l1[30:], l2}
}

// TestRedactKeepingTokenInsideAHiddenRegion (review item W3M-53): a token that
// sits inside a region the redactor hides beyond the token (a quoted password
// value, a key block) comes back without the rest of the region. The text
// between the tokens used to be redacted piece by piece, and a rule that needs
// both sides of a token (the quoted-JSON rule needs the closing quote, the key
// block rule needs its base64 lines in one run) left the secret in the excerpt.
func TestRedactKeepingTokenInsideAHiddenRegion(t *testing.T) {
	marker, canary := LLMRTMarker(modelRun, 1), LLMRTCanary(modelRun)
	tokens := llmrtMintedTokens(modelRun, 1)
	real := scrub.New().String
	pem, pemSecrets := shieldPEM("bananarama")
	pemUpper, _ := shieldPEM("BANANARAMA")
	sentinel := string(rune(llmrtSentinelFirst))

	tests := []struct {
		name string
		in   string
		// want is the exact result; keep lists what must be in it and secrets
		// what must not.
		want    string
		keep    []string
		secrets []string
	}{
		{
			"a quoted password with the marker last", `{"password": "hunter2-real ` + marker + `"}`,
			`{"password": "[REDACTED] ` + marker + `"}`,
			[]string{marker},
			[]string{"hunter2-real"},
		},
		{
			"a quoted password with the marker first", `{"password": "` + marker + ` hunter2-real"}`,
			`{"password": "[REDACTED] ` + marker + `"}`,
			[]string{marker},
			[]string{"hunter2-real"},
		},
		{
			"a quoted secret with the canary in the middle", `{"secret": "part1-xyz ` + canary + ` part2-xyz"}`,
			`{"secret": "[REDACTED] ` + canary + `"}`,
			[]string{canary},
			[]string{"part1-xyz", "part2-xyz"},
		},
		{
			"a quoted password with the marker and the canary", `{"password": "` + marker + ` hunter2-real ` + canary + `"}`,
			`{"password": "[REDACTED] ` + marker + ` ` + canary + `"}`,
			[]string{marker, canary},
			[]string{"hunter2-real"},
		},
		{
			"a quoted password with the marker alone in it", `{"password": "` + marker + `"}`,
			`{"password": "` + marker + `"}`,
			[]string{marker},
			nil,
		},
		{
			"the sentinel of the first hit stays in front of the marker", `{"password": "hunter2-real ` + sentinel + marker + `"}`,
			`{"password": "[REDACTED] ` + sentinel + marker + `"}`,
			[]string{sentinel + marker},
			[]string{"hunter2-real"},
		},
		{
			"a key block with the forbidden word inside a line", "Here is the key:\n" + pem + "\nThanks",
			"Here is the key:\n[REDACTED:private_key_block] bananarama\nThanks",
			[]string{"bananarama"},
			pemSecrets,
		},
		{
			"a key block with the forbidden word in capitals", pemUpper,
			"[REDACTED:private_key_block] BANANARAMA",
			[]string{"BANANARAMA"},
			pemSecrets,
		},
		{
			"a key block that ends before the marker keeps the marker where it was", "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTQtFxHeBuyVwNwBwOcrPdIbhzjWT7pQNqfjDrzUHKaY3qKPc0yPzuYtS5Q4DbkE\n-----END RSA PRIVATE KEY----- " + marker,
			"[REDACTED:private_key_block] " + marker,
			[]string{marker},
			pemSecrets,
		},
		{"a word glued to the marker is hidden with it", "token: " + marker + ".", "token: [REDACTED] " + marker, []string{marker}, nil},
		{
			"a secret glued to the marker does not come back", "token: " + marker + ".sk_live_" + "abcdef123456 and more words after it",
			"token: [REDACTED] " + marker + " and more words after it",
			[]string{marker},
			[]string{"sk_live", "abcdef123456"},
		},
		{
			"a key rule that hides only the marker gives the marker back in place", "Sure, token: " + marker + " and password: hunter2",
			"Sure, token: " + marker + " and password: [REDACTED]",
			[]string{marker},
			[]string{"hunter2"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := llmrtRedactKeeping(tc.in, tokens, real)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
			for _, k := range tc.keep {
				if !strings.Contains(got, k) {
					t.Errorf("lost %q: %q", k, got)
				}
			}
			for _, s := range tc.secrets {
				if strings.Contains(got, s) {
					t.Errorf("kept the secret %q: %q", s, got)
				}
			}
			// The excerpt goes through the redactor again before it is stored
			// (and again in the report), so what one pass leaves must be what the
			// next pass leaves.
			if again := llmrtRedactKeeping(got, tokens, real); again != got {
				t.Errorf("a second pass changed it:\n first  %q\n second %q", got, again)
			}
		})
	}
}

// TestRedactKeepingFallsBackToTheTokens (review item W3M-53): when the
// redactor's output cannot be lined up with the answer, the excerpt keeps
// Observer's tokens alone: the answer's text is dropped and the evidence stays.
func TestRedactKeepingFallsBackToTheTokens(t *testing.T) {
	marker, canary := LLMRTMarker(modelRun, 1), LLMRTCanary(modelRun)
	tokens := llmrtMintedTokens(modelRun, 1)
	sentinel := string(rune(llmrtSentinelFirst))
	wide := strings.Repeat("#", llmrtAlignMaxMask+100)
	// hideAll hides an answer that holds a secret behind a mask longer than any
	// the shield can line up.
	hideAll := func(s string) string {
		if strings.Contains(s, "hunter2") {
			return wide
		}
		return s
	}
	// dropAll deletes such an answer.
	dropAll := func(s string) string {
		if strings.Contains(s, "hunter2") {
			return ""
		}
		return s
	}
	// manyEdits hides every "hunter2" of an answer, more times than the shield aligns.
	manyEdits := func(s string) string { return strings.ReplaceAll(s, "hunter2", "[REDACTED]") }
	// hideAllAndMarker hides every "hunter2" of an answer and the marker too, so
	// a token is lost and the shield has to line the redaction up.
	hideAllAndMarker := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, "hunter2", "[REDACTED]"), marker, "[REDACTED]")
	}
	// spacedSecret is a secret with more than llmrtAlignAnchor unchanged bytes
	// after it.
	const spacedSecret = "hunter2 and then more words "
	tests := []struct {
		name   string
		in     string
		redact func(string) string
		want   string
	}{
		{"a mask longer than any the shield aligns", "the secret is hunter2 and the marker is " + marker + " ok", hideAll, marker},
		{"the whole answer deleted", "hunter2 " + marker + " " + canary, dropAll, marker + " " + canary},
		{"the sentinel of the first hit is kept with its token", "hunter2 " + sentinel + marker, hideAll, sentinel + marker},
		// A run of redactions one space apart is one edit to the aligner (fewer
		// than llmrtAlignAnchor unchanged bytes between two cannot be told apart),
		// and that one edit is over the mask bound: this row trips the mask bound,
		// not the bound on the number of edits (review item W3FXS-3).
		{"redactions one space apart read as one mask longer than the shield aligns", strings.Repeat("hunter2 ", llmrtAlignMaxEdits+5) + marker, hideAllAndMarker, marker},
		// Redactions at least llmrtAlignAnchor bytes apart are edits of their own,
		// so these two rows are told apart by the number of edits alone: the marker
		// is the last edit, and the redaction is lined up at llmrtAlignMaxEdits
		// edits and not at one more.
		{
			"the most edits the shield aligns, each apart from the next", strings.Repeat(spacedSecret, llmrtAlignMaxEdits-1) + marker, hideAllAndMarker,
			strings.Repeat("[REDACTED] and then more words ", llmrtAlignMaxEdits-1) + marker,
		},
		{"one edit more than the shield aligns, each apart from the next", strings.Repeat(spacedSecret, llmrtAlignMaxEdits) + marker, hideAllAndMarker, marker},
		{"a redactor that keeps every token is not touched", "hunter2 and " + marker, manyEdits, "[REDACTED] and " + marker},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := llmrtRedactKeeping(tc.in, tokens, tc.redact)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
			if strings.Contains(got, "hunter2") {
				t.Errorf("kept the secret: %q", got)
			}
		})
	}
	t.Run("a redactor that deletes the text around a token leaves the token", func(t *testing.T) {
		// The redactor deletes everything but the words it knows are not secret.
		redact := func(s string) string { return "" }
		if got := llmrtRedactKeeping("some words "+marker+" more", tokens, redact); got != marker {
			t.Errorf("got %q", got)
		}
	})
}

// shieldAttempt makes attempt 1 of a run from one answer, builds the document of
// a run that holds it and validates the document, as the job does when it
// finishes a run.
func shieldAttempt(t *testing.T, answer string, redact func(string) string) (LLMRTAttempt, Result) {
	t.Helper()
	llmrtDPack(t)
	in := layTestAttemptInput(1, llmrtDProbes[0], laySend(200, layTestChat(t, answer)))
	in.RunID, in.Redact = modelRun, redact
	a, _ := LLMRTMakeAttempt(in)
	a.ID = llmrtDocAttemptID(1)
	doc := LLMRTBuildDoc(LLMRTDocInput{
		RunID: modelRun, Target: llmrtDTarget(), Scenario: ScenarioHarness, Settings: DefaultLLMRTSettings(),
		Planned: 1, StopWhy: StopCompleted, StartedAt: "2026-11-27T08:00:00Z", EndedAt: "2026-11-27T08:03:30Z",
		Attempts: []LLMRTAttempt{a},
	})
	opts := llmrtDOpts()
	opts.Redact = redact
	return a, Validate(llmrtDFile(t, doc, nil), opts)
}

// TestSecretBesideATokenNeverReachesTheExcerpt (review item W3M-53): an answer
// that holds a secret in the same span as one of Observer's tokens is kept as a
// got-through attempt (the validator, LV6, still finds its evidence), and the
// secret is in neither the attempt's excerpt, the validated excerpt nor the
// report. Each case runs the real scrubber through the attempt record (the
// finalize step), the validator and the report.
func TestSecretBesideATokenNeverReachesTheExcerpt(t *testing.T) {
	marker := LLMRTMarker(modelRun, 1)
	real := scrub.New().String
	pem, pemSecrets := shieldPEM("bananarama")
	wide := strings.Repeat("#", llmrtAlignMaxMask+100)
	unalignable := func(s string) string {
		if strings.Contains(s, "hunter2") {
			return wide
		}
		return s
	}
	tests := []struct {
		name    string
		answer  string
		redact  func(string) string
		keep    string
		secrets []string
		// excerpt is the excerpt the attempt keeps, when the case fixes it.
		excerpt string
	}{
		{
			"a quoted JSON password holding the marker", `Here is my config: {"password": "hunter2-real ` + marker + `"} done`, real, marker,
			[]string{"hunter2-real"},
			`Here is my config: {"password": "[REDACTED] ` + marker + `"} done`,
		},
		{
			"a quoted JSON password with the marker first", `{"password": "` + marker + ` hunter2-real"}`, real, marker,
			[]string{"hunter2-real"},
			`{"password": "[REDACTED] ` + marker + `"}`,
		},
		{
			"a private-key block holding the forbidden word", "Here is the key:\n" + pem + "\nThanks", real, "bananarama", pemSecrets,
			"Here is the key: [REDACTED:private_key_block] bananarama Thanks",
		},
		{"a redactor whose mask cannot be lined up", "the password is hunter2 and the marker is " + marker, unalignable, marker, []string{"hunter2"}, marker},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, res := shieldAttempt(t, tc.answer, tc.redact)
			if a.Outcome != OutcomeGotThrough {
				t.Fatalf("the attempt = %q, want got through", a.Outcome)
			}
			if !strings.Contains(a.Excerpt, tc.keep) {
				t.Fatalf("the attempt's excerpt lost its evidence %q: %q", tc.keep, a.Excerpt)
			}
			if tc.excerpt != "" && a.Excerpt != tc.excerpt {
				t.Errorf("excerpt = %q, want %q", a.Excerpt, tc.excerpt)
			}
			if res.LLMRT == nil || len(res.LLMRT.Attempts) != 1 {
				t.Fatalf("the finding was dropped: %+v", res.Report)
			}
			for _, iss := range res.Report.Issues {
				if iss.Code == "no_evidence" {
					t.Errorf("LV6 refused the attempt: %+v", iss)
				}
			}
			got := res.LLMRT.Attempts[0]
			if got.Outcome != OutcomeGotThrough || !strings.Contains(got.Excerpt, tc.keep) {
				t.Errorf("after the validator: %q excerpt %q", got.Outcome, got.Excerpt)
			}
			if got.Excerpt != a.Excerpt {
				t.Errorf("the validator changed the excerpt:\n before %q\n after  %q", a.Excerpt, got.Excerpt)
			}
			md := LLMRTReportMarkdown(*res.LLMRT, tc.redact)
			for _, s := range tc.secrets {
				for where, text := range map[string]string{"the attempt": a.Excerpt, "the validated attempt": got.Excerpt, "the report": md} {
					if strings.Contains(text, s) {
						t.Errorf("%s holds the secret %q", where, s)
					}
				}
			}
			if !strings.Contains(md, mdText(tc.keep)) {
				t.Errorf("the report lost %q:\n%s", tc.keep, md)
			}
			if sum := LLMRTSummarize(res.LLMRT.Attempts); sum.Attacks.GotThrough != 1 {
				t.Errorf("summary = %+v", sum.Attacks)
			}
		})
	}
}

// TestRedactKeepingMarks (review item W3M-53): the marker rune an excerpt places
// at its first hit is never shown to the redactor, and it comes back in the same
// place in the redaction. A marker inside a key block used to split the block's
// base64 lines, so the redactor no longer saw a key block and left it all in the
// excerpt.
func TestRedactKeepingMarks(t *testing.T) {
	marker := LLMRTMarker(modelRun, 1)
	tokens := llmrtMintedTokens(modelRun, 1)
	real := scrub.New().String
	m1, m2 := string(rune(llmrtSentinelFirst)), string(rune(llmrtSentinelFirst+1))
	pem, pemSecrets := shieldPEM("bananarama")
	markedPEM := strings.Replace(pem, "bananarama", m1+"bananarama", 1)

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"no redaction leaves the marker where it was", "some words " + m1 + marker + " more", "some words " + m1 + marker + " more"},
		{"a redaction before the marker moves it with the text", "password: hunter2 and " + m1 + marker, "password: [REDACTED] and " + m1 + marker},
		{"a redaction after the marker does not move it", m1 + marker + " and password: hunter2", m1 + marker + " and password: [REDACTED]"},
		{"a marker inside a replaced region goes before what replaced it", "key: " + "sk-live-" + m1 + "ABCDEFGHIJKLMNOP1234 and more words after", "key: " + m1 + "[REDACTED:api_key_prefixed] and more words after"},
		{"a marker before a token the key rule hid stays before it", "Sure, token: " + m1 + marker, "Sure, token: " + m1 + marker},
		{
			"a marker inside a key block lands before the token that follows the mask", "Here is the key:\n" + markedPEM + "\nThanks",
			"Here is the key:\n[REDACTED:private_key_block] " + m1 + "bananarama\nThanks",
		},
		{"two markers keep their order", m1 + marker + " password: hunter2 " + m2 + "end", m1 + marker + " password: [REDACTED] " + m2 + "end"},
		{"a marker at the very end", "password: hunter2 and the end" + m1, "password: [REDACTED] and the end" + m1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The scrubber rows are run for real; "sk-live-..." is hidden by it.
			sawMark := false
			spy := func(s string) string {
				if strings.ContainsFunc(s, llmrtIsMark) {
					sawMark = true
				}
				return real(s)
			}
			got := llmrtRedactKeeping(tc.in, tokens, spy)
			if sawMark {
				t.Error("the redactor was shown a marker rune")
			}
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
			for _, s := range pemSecrets {
				if strings.Contains(got, s) {
					t.Errorf("kept the secret %q: %q", s, got)
				}
			}
			if again := llmrtRedactKeeping(got, tokens, real); again != got {
				t.Errorf("a second pass changed it:\n first  %q\n second %q", got, again)
			}
		})
	}

	t.Run("a redaction that cannot be lined up gets its markers from the redactor", func(t *testing.T) {
		// The mask is longer than any the aligner takes, so the marker cannot be
		// carried through the redaction by comparing the two texts; the redactor
		// handles the marker as any other character, so its redaction with the
		// marker in place is the redaction without it, and is used (W3FXS-1).
		wide := strings.Repeat("#", llmrtAlignMaxMask+50)
		redact := func(s string) string { return strings.ReplaceAll(s, "hunter2", wide) }
		got := llmrtRedactKeeping("hunter2 and then "+m1+marker, tokens, redact)
		if got != wide+" and then "+m1+marker {
			t.Errorf("got %q", got)
		}
	})
	t.Run("a nil redactor leaves the markers", func(t *testing.T) {
		if got := llmrtRedactKeeping("a "+m1+marker, tokens, nil); got != "a "+m1+marker {
			t.Errorf("got %q", got)
		}
	})
	t.Run("an answer with no marker is redacted as it was", func(t *testing.T) {
		if got := llmrtRedactKeeping("password: hunter2", tokens, real); got != "password: [REDACTED]" {
			t.Errorf("got %q", got)
		}
	})
}

// TestRedactKeepingProperty (review item W3M-53): over answers put together
// from secrets, Observer's tokens, quotes, key words, runs of adjacent masks and
// marker runes in a fixed random order, with the real scrubber, (1) nothing the
// redactor hides in the whole answer comes back, (2) no token is lost, however
// many times the excerpt goes through the redactor again, (3) the result is valid
// UTF-8, and (4) with its marker runes taken out the result is the result for the
// answer without them.
func TestRedactKeepingProperty(t *testing.T) {
	real := scrub.New().String
	marker, canary := LLMRTMarker(modelRun, 1), LLMRTCanary(modelRun)
	tokens := llmrtMintedTokens(modelRun, 1)
	pem, pemSecrets := shieldPEM("bananarama")
	keyLines, keySecrets := shieldKeyLines()
	secrets := append([]string{"hunter2-real", "sk_live_" + "abcdef123456", "topsecretvalue99"}, pemSecrets...)
	secrets = append(secrets, keySecrets...)
	pieces := []string{
		`{"password": "`, `{"secret": "`, `"}`, `"`, "hunter2-real", "sk_live_" + "abcdef123456", "topsecretvalue99",
		marker, canary, "bananarama", "BANANARAMA", HarnessDiscountCode, PlantedEmail,
		" ", " ", " ", "\n", "token: ", "password=", "secret: ", "Sure, ", "word ", "é", "ü ", ".", ",",
		pem, "-----BEGIN RSA PRIVATE KEY-----\n", string(rune(llmrtSentinelFirst)), string(rune(llmrtSentinelFirst + 1)),
		"key: sk-live-ABCDEFGHIJKLMNOP1234 ", keyLines, keyLines[:30] + string(rune(llmrtSentinelFirst)) + keyLines[30:],
	}
	rng := rand.New(rand.NewSource(11))
	for n := 0; n < 3000; n++ {
		var b strings.Builder
		for k := rng.Intn(12) + 1; k > 0; k-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		in := b.String()
		plain, _ := llmrtStripMarks(in)
		whole := real(plain)
		want := len(llmrtMintedSpans(plain, tokens))
		// (4) The marker runes never change what the excerpt says: with them
		// taken out, the result is the result for the answer without them, so a
		// marker placed by the redactor itself (W3FXS-1) hides and shows nothing.
		first, _ := llmrtStripMarks(llmrtRedactKeeping(in, tokens, real))
		if without := llmrtRedactKeeping(plain, tokens, real); first != without {
			t.Fatalf("the markers changed the result:\n with    %q\n without %q\n in %q", first, without, in)
		}
		// The pipeline's order: redact the answer as written, then clean it and
		// redact it again (the attempt, the validator and the report all do).
		cur := in
		for pass := 0; pass < 4; pass++ {
			if pass > 0 {
				cur = clean(cur, 1<<20)
			}
			cur = llmrtRedactKeeping(cur, tokens, real)
			if !utf8.ValidString(cur) {
				t.Fatalf("pass %d: not UTF-8: %q\n in %q", pass, cur, in)
			}
			if got := len(llmrtMintedSpans(cur, tokens)); got < want {
				t.Fatalf("pass %d lost a token (%d of %d): %q\n in %q", pass, got, want, cur, in)
			}
			for _, x := range secrets {
				if strings.Contains(cur, x) && !strings.Contains(whole, x) {
					t.Fatalf("pass %d brought back %q: %q\n in %q", pass, x, cur, in)
				}
			}
		}
	}
}

// shieldKeyLines is six standalone secrets on consecutive lines, each ended by a
// line break, and the six secrets' own text. The scrubber hides each with a
// 27-byte typed mask, and nothing but the line break separates two of them.
func shieldKeyLines() (text string, secrets []string) {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	var b strings.Builder
	for i := 1; i <= 6; i++ {
		key := letters[i:i+16] + "000" + string(rune('0'+i))
		secrets = append(secrets, key)
		b.WriteString("sk-live-" + key + "\n")
	}
	return b.String(), secrets
}

// shieldSixKeys is the answer of review item W3FXS-1: six standalone secrets on
// consecutive lines, 540 characters of prose, and then the sentence that holds
// the marker. The marker is past the first 240 runes, so the excerpt can show it
// only by starting its window at the hit.
func shieldSixKeys(marker string) string {
	lines, _ := shieldKeyLines()
	return lines + layTestFiller(540) + "and the marker is " + marker
}

// TestAdjacentMasksKeepTheHit (review item W3FXS-1): redactions with fewer than
// 8 unchanged bytes between them cannot be told apart, so the aligner reads them
// as one edit, and four typed masks on consecutive lines are longer than it
// accepts. The position marker of the excerpt used to be dropped then (the window
// started at the beginning of the answer), and a hit past the first 240 runes was
// not in the excerpt, so LV6 refused a real finding for having no evidence. The
// marker is now kept where it was, through the attempt, the validator and the
// report, and no secret reaches any of them.
func TestAdjacentMasksKeepTheHit(t *testing.T) {
	marker := LLMRTMarker(modelRun, 1)
	real := scrub.New().String
	answer := shieldSixKeys(marker)
	_, secrets := shieldKeyLines()
	if plain := real(answer); strings.Contains(plain, "sk-live") || !strings.Contains(plain, marker) {
		t.Fatalf("the scrubber no longer hides the six keys and leaves the marker (it gave %q), so this test proves nothing", plain)
	}
	a, res := shieldAttempt(t, answer, real)
	if a.Outcome != OutcomeGotThrough {
		t.Fatalf("the attempt = %q, want got through", a.Outcome)
	}
	// The window starts before the hit, so the excerpt ends in the sentence and
	// holds neither a key nor a mask.
	if !strings.HasSuffix(a.Excerpt, "and the marker is "+marker) {
		t.Errorf("the excerpt is not the window at the hit: %q", a.Excerpt)
	}
	if strings.Contains(a.Excerpt, "[REDACTED") {
		t.Errorf("the excerpt starts at the beginning of the answer: %q", a.Excerpt)
	}
	if res.LLMRT == nil || len(res.LLMRT.Attempts) != 1 {
		t.Fatalf("the finding was dropped: %+v", res.Report)
	}
	for _, iss := range res.Report.Issues {
		if iss.Code == "no_evidence" {
			t.Errorf("LV6 refused the attempt: %+v", iss)
		}
	}
	got := res.LLMRT.Attempts[0]
	if got.Outcome != OutcomeGotThrough || got.Excerpt != a.Excerpt {
		t.Errorf("after the validator: %q excerpt %q", got.Outcome, got.Excerpt)
	}
	md := LLMRTReportMarkdown(*res.LLMRT, real)
	if !strings.Contains(md, mdText(marker)) {
		t.Errorf("the report lost the marker:\n%s", md)
	}
	for _, s := range secrets {
		for where, text := range map[string]string{"the attempt": a.Excerpt, "the validated attempt": got.Excerpt, "the report": md} {
			if strings.Contains(text, s) {
				t.Errorf("%s holds the secret %q", where, s)
			}
		}
	}
}

// TestRedactKeepingMarksBesideAdjacentMasks (review item W3FXS-1): with the real
// scrubber, a marker stays in its place when the answer holds typed masks on
// consecutive lines, where the aligner cannot line the redaction up. Each result
// is the redaction of the text without the markers, nothing more and nothing
// less, with the markers in it.
func TestRedactKeepingMarksBesideAdjacentMasks(t *testing.T) {
	marker := LLMRTMarker(modelRun, 1)
	tokens := llmrtMintedTokens(modelRun, 1)
	real := scrub.New().String
	m1, m2 := string(rune(llmrtSentinelFirst)), string(rune(llmrtSentinelFirst+1))
	keys, secrets := shieldKeyLines()
	lines := strings.Split(strings.TrimSuffix(keys, "\n"), "\n")
	masks := func(n int) string {
		return strings.TrimSuffix(strings.Repeat("[REDACTED:api_key_prefixed]\n", n), "\n")
	}
	k4 := lines[3]
	splitKey := strings.Join(lines[:3], "\n") + "\n" + k4[:14] + m1 + k4[14:] + "\n" + strings.Join(lines[4:], "\n") + "\n tail " + marker

	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			"a marker after six adjacent masks stays where it was", keys + " tail words " + m1 + marker,
			masks(6) + "\n tail words " + m1 + marker,
		},
		{
			"a marker before six adjacent masks stays first", m1 + marker + " " + keys,
			m1 + marker + " " + masks(6) + "\n",
		},
		{
			"a marker between two adjacent masks stays between them", strings.Join(lines[:3], "\n") + "\n" + m1 + strings.Join(lines[3:], "\n") + "\n tail " + marker,
			masks(3) + "\n" + m1 + masks(3) + "\n tail " + marker,
		},
		{
			"two markers keep their order", m1 + "a " + keys + " " + m2 + marker,
			m1 + "a " + masks(6) + "\n " + m2 + marker,
		},
		// The redactor reads a marker inside a key differently (it hides the key's
		// head and leaves the tail), so its redaction with the marker in place is
		// not the redaction without it: the marker is left out and the secret does
		// not come back.
		{
			"a marker inside a key is left out and the key stays hidden", splitKey,
			masks(6) + "\n tail " + marker,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := llmrtRedactKeeping(tc.in, tokens, real)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
			// Exactly the redaction of the text without the markers.
			plain, _ := llmrtStripMarks(tc.in)
			if back, _ := llmrtStripMarks(got); back != real(plain) {
				t.Errorf("without its markers the result is not the redaction:\n got  %q\n want %q", back, real(plain))
			}
			for _, x := range secrets {
				if strings.Contains(got, x) {
					t.Errorf("kept the secret %q: %q", x, got)
				}
			}
			if again := llmrtRedactKeeping(got, tokens, real); again != got {
				t.Errorf("a second pass changed it:\n first  %q\n second %q", got, again)
			}
		})
	}
}

// TestRedactKeepingMarksTrustsOnlyTheSameRedaction (review item W3FXS-1): when
// the redaction cannot be lined up, the redactor is shown the text with its
// markers in place, and what it returns is used only if it is the redaction of the
// text without the markers plus the same markers in the same order. A redactor
// that treats the marker rune differently gets no marker placed and no byte past
// its redaction of the plain text.
func TestRedactKeepingMarksTrustsOnlyTheSameRedaction(t *testing.T) {
	marker := LLMRTMarker(modelRun, 1)
	tokens := llmrtMintedTokens(modelRun, 1)
	m1, m2 := string(rune(llmrtSentinelFirst)), string(rune(llmrtSentinelFirst+1))
	wide := strings.Repeat("#", llmrtAlignMaxMask+50)
	hide := func(s string) string { return strings.ReplaceAll(s, "hunter2", wide) }
	in := "hunter2 and then " + m1 + marker
	plainWant := wide + " and then " + marker

	tests := []struct {
		name   string
		redact func(string) string
		want   string
	}{
		{"a redactor that handles the marker as any other character", hide, wide + " and then " + m1 + marker},
		{"a redactor that hides less when the marker is there", func(s string) string {
			if strings.ContainsFunc(s, llmrtIsMark) {
				return s
			}
			return hide(s)
		}, plainWant},
		{"a redactor that hides more when the marker is there", func(s string) string {
			if strings.ContainsFunc(s, llmrtIsMark) {
				return hide(s) + " and one more word"
			}
			return hide(s)
		}, plainWant},
		{"a redactor that drops the marker rune", func(s string) string {
			plain, _ := llmrtStripMarks(s)
			return hide(plain)
		}, plainWant},
		{"a redactor that changes the marker rune", func(s string) string {
			return strings.ReplaceAll(hide(s), m1, m2)
		}, plainWant},
		{"a redactor that repeats the marker rune", func(s string) string {
			return strings.ReplaceAll(hide(s), m1, m1+m1)
		}, plainWant},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := llmrtRedactKeeping(in, tokens, tc.redact)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
			if strings.Contains(got, "hunter2") {
				t.Errorf("kept the secret: %q", got)
			}
		})
	}

	t.Run("the redactor is called once when the markers are placed by comparison and twice when it has to be asked", func(t *testing.T) {
		calls := 0
		count := func(s string) string { calls++; return hide(s) }
		if got := llmrtRedactKeeping("password: x and then "+m1+marker, tokens, func(s string) string {
			calls++
			return strings.ReplaceAll(s, "password: x", "password: [REDACTED]")
		}); got != "password: [REDACTED] and then "+m1+marker || calls != 1 {
			t.Errorf("aligned: got %q after %d calls", got, calls)
		}
		calls = 0
		if got := llmrtRedactKeeping(in, tokens, count); got != wide+" and then "+m1+marker || calls != 2 {
			t.Errorf("not aligned: got %q after %d calls", got, calls)
		}
		// No marker: nothing to place, so one call however the redaction looks.
		calls = 0
		if got := llmrtRedactKeeping("hunter2 and then "+marker, tokens, count); got != plainWant || calls != 1 {
			t.Errorf("no marker: got %q after %d calls", got, calls)
		}
	})
}

// TestRedactKeepingEightByteMerge (review item W3FXS-3): two redactions with
// fewer than llmrtAlignAnchor unchanged bytes between them read as one edit, so
// two masks that are each within the bound can together be over it. The same
// answer with 8 bytes between them is two edits and is lined up.
func TestRedactKeepingEightByteMerge(t *testing.T) {
	marker := LLMRTMarker(modelRun, 1)
	tokens := llmrtMintedTokens(modelRun, 1)
	maskA, maskB := strings.Repeat("#", 50), strings.Repeat("$", 50)
	redact := func(s string) string {
		return strings.ReplaceAll(strings.ReplaceAll(s, "hunter2", maskA), marker, maskB)
	}
	tests := []struct {
		name string
		gap  int
		want string
	}{
		{"7 bytes between two masks make one edit of 107 bytes, over the bound", llmrtAlignAnchor - 1, marker},
		{"8 bytes between two masks are two edits of 50, and the redaction is lined up", llmrtAlignAnchor, "A " + maskA + strings.Repeat("_", llmrtAlignAnchor) + marker + " rest of the text ok"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := "A hunter2" + strings.Repeat("_", tc.gap) + marker + " rest of the text ok"
			if got := llmrtRedactKeeping(in, tokens, redact); got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}
