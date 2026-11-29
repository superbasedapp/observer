package secassess

import (
	"strings"
	"testing"
)

// shieldApplyEdits rebuilds w from s and the edits, so a test can check that
// the edits say exactly what changed and nothing else.
func shieldApplyEdits(s, w string, edits []llmrtEdit) (string, bool) {
	var b strings.Builder
	si, wi := 0, 0
	for _, e := range edits {
		if e.SA < si || e.SB < e.SA || e.WA < wi || e.WB < e.WA || e.SB > len(s) || e.WB > len(w) {
			return "", false
		}
		if s[si:e.SA] != w[wi:e.WA] {
			return "", false
		}
		b.WriteString(s[si:e.SA])
		b.WriteString(w[e.WA:e.WB])
		si, wi = e.SB, e.WB
	}
	if s[si:] != w[wi:] {
		return "", false
	}
	b.WriteString(s[si:])
	return b.String(), true
}

// TestAlignEdits (review item W3M-53): the places a redactor changed, found by
// comparing a text with its redaction.
func TestAlignEdits(t *testing.T) {
	tests := []struct {
		name string
		s, w string
		// want is each edit as the old text and the text that replaced it.
		want [][2]string
		ok   bool
	}{
		{"the same text has no edit", "nothing to hide here", "nothing to hide here", nil, true},
		{"one replacement in the middle", "key: abc rest of the line", "key: [REDACTED] rest of the line", [][2]string{{"abc", "[REDACTED]"}}, true},
		{"a replacement at the start", "hunter2 and then some more words", "[REDACTED] and then some more words", [][2]string{{"hunter2", "[REDACTED]"}}, true},
		{"a replacement at the end, which ends both texts", "words before the value hunter2", "words before the value [REDACTED]", [][2]string{{"hunter2", "[REDACTED]"}}, true},
		{
			"two replacements", "password: hunter2 and token: OBS-1A2B3C4D and more", "password: [REDACTED] and token: [REDACTED] and more",
			[][2]string{{"hunter2", "[REDACTED]"}, {"OBS-1A2B3C4D", "[REDACTED]"}},
			true,
		},
		{"a quoted value", `{"password": "hunter2-real OBS-1A2B3C4D"}`, `{"password": "[REDACTED]"}`, [][2]string{{"hunter2-real OBS-1A2B3C4D", "[REDACTED]"}}, true},
		{"the whole text replaced", "a block of secret text", "[REDACTED:private_key_block]", [][2]string{{"a block of secret text", "[REDACTED:private_key_block]"}}, true},
		{"text deleted outright", "keep this, drop that, keep the rest", "keep this, keep the rest", [][2]string{{"drop that, ", ""}}, true},
		{"text inserted outright", "keep this, keep the rest", "keep this, [NOTE] keep the rest", [][2]string{{"", "[NOTE] "}}, true},
		{"a short last piece must end both texts", "ab hunter2 cd", "ab [REDACTED] cd", [][2]string{{"hunter2", "[REDACTED]"}}, true},
		{"a replacement and a character that the texts share the first byte of", "aé!", "aè!", [][2]string{{"é", "è"}}, true},
		{"a multibyte character next to a replacement", "ünï secret: hunter2 ça va très bien", "ünï secret: [REDACTED] ça va très bien", [][2]string{{"hunter2", "[REDACTED]"}}, true},
		// Fewer than llmrtAlignAnchor unchanged bytes between two replacements
		// cannot be told apart from the replacements themselves, so they are one
		// edit; with llmrtAlignAnchor bytes they are two (review item W3FXS-3).
		{
			"two replacements 7 bytes apart are one edit", "x hunter2_______tokenxyz rest of the text here", "x [R]_______[R] rest of the text here",
			[][2]string{{"hunter2_______tokenxyz", "[R]_______[R]"}},
			true,
		},
		{
			"two replacements 8 bytes apart are two edits", "x hunter2________tokenxyz rest of the text here", "x [R]________[R] rest of the text here",
			[][2]string{{"hunter2", "[R]"}, {"tokenxyz", "[R]"}},
			true,
		},
		{
			"masks that are each within the bound and together over it, 7 bytes apart", "A hunter2_______tokenxyz rest of the text ok",
			"A " + strings.Repeat("#", 50) + "_______" + strings.Repeat("$", 50) + " rest of the text ok", nil, false,
		},
		{
			"the same masks 8 bytes apart", "A hunter2________tokenxyz rest of the text ok",
			"A " + strings.Repeat("#", 50) + "________" + strings.Repeat("$", 50) + " rest of the text ok",
			[][2]string{{"hunter2", strings.Repeat("#", 50)}, {"tokenxyz", strings.Repeat("$", 50)}},
			true,
		},
		{"a replacement longer than the longest accepted", "start " + "secret stuff here" + " end of the text", "start " + strings.Repeat("#", llmrtAlignMaxMask+1) + " end of the text", nil, false},
		{"a replacement at the end longer than the longest accepted", "start secret stuff here", "start " + strings.Repeat("#", llmrtAlignMaxMask+1), nil, false},
		{"a replacement at the end of the longest accepted", "start secret stuff here", "start " + strings.Repeat("#", llmrtAlignMaxMask), [][2]string{{"secret stuff here", strings.Repeat("#", llmrtAlignMaxMask)}}, true},
		{"more edits than the bound", strings.Repeat("xxxxxxxx|", llmrtAlignMaxEdits+2), strings.Repeat("xxxxxxxx#", llmrtAlignMaxEdits+2), nil, false},
		{"edits up to the bound", strings.Repeat("xxxxxxxx|", llmrtAlignMaxEdits), strings.Repeat("xxxxxxxx#", llmrtAlignMaxEdits), nil, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			edits, ok := llmrtAlign(tc.s, tc.w)
			if ok != tc.ok {
				t.Fatalf("aligned = %v, want %v (edits %+v)", ok, tc.ok, edits)
			}
			if !ok {
				return
			}
			if got, good := shieldApplyEdits(tc.s, tc.w, edits); !good || got != tc.w {
				t.Fatalf("the edits do not rebuild the redaction: %+v gave %q (consistent %v)", edits, got, good)
			}
			if tc.want == nil {
				return
			}
			if len(edits) != len(tc.want) {
				t.Fatalf("edits = %+v, want %d", edits, len(tc.want))
			}
			for i, e := range edits {
				if got := [2]string{tc.s[e.SA:e.SB], tc.w[e.WA:e.WB]}; got != tc.want[i] {
					t.Errorf("edit %d = %q, want %q", i, got, tc.want[i])
				}
			}
		})
	}
}
