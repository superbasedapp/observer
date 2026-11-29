package fixture

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed fixture.json
var fixtureJSON []byte

// Word is one fixture word and its cl100k_base token counts, bare (the first
// word of a text) and with a leading space (every later word).
type Word struct {
	W      string `json:"w"`
	Bare   int    `json:"bare"`
	Spaced int    `json:"spaced"`
}

// Size is one recorded prompt size.
type Size struct {
	Name         string `json:"name"`
	TargetTokens int    `json:"target_tokens,omitempty"`
	TargetBytes  int    `json:"target_bytes,omitempty"`
	Words        int    `json:"words"`
	Tokens       int    `json:"tokens"`
	Bytes        int    `json:"bytes"`
	SHA256       string `json:"sha256"`
}

// File is the decoded fixture.json.
type File struct {
	Tokenizer   string `json:"tokenizer"`
	CountedWith string `json:"counted_with"`
	Rule        string `json:"rule"`
	Seed        uint64 `json:"seed"`
	Words       []Word `json:"words"`
	Sizes       []Size `json:"sizes"`
}

// Load decodes the embedded fixture.
func Load() (File, error) {
	var f File
	if err := json.Unmarshal(fixtureJSON, &f); err != nil {
		return File{}, fmt.Errorf("fixture: %w", err)
	}
	if len(f.Words) == 0 {
		return File{}, fmt.Errorf("fixture: no words")
	}
	return f, nil
}

// xorshift64 is the fixture's deterministic generator (no math/rand, whose
// stream is not a stable contract across Go releases).
type xorshift64 uint64

func (x *xorshift64) next() uint64 {
	v := uint64(*x)
	v ^= v << 13
	v ^= v >> 7
	v ^= v << 17
	*x = xorshift64(v)
	return v
}

// Generate builds the text for a target. With targetTokens > 0 it stops at
// exactly that many tokens (choosing a 1-token word when only one token is
// left); with targetBytes > 0 it stops at the first word that reaches that
// many bytes. It returns the text and its token and word counts.
func (f File) Generate(targetTokens, targetBytes int) (text string, tokens, words int) {
	rng := xorshift64(f.Seed | 1)
	one := f.oneTokenWords()
	var b strings.Builder
	for {
		if targetTokens > 0 && tokens >= targetTokens {
			break
		}
		if targetBytes > 0 && b.Len() >= targetBytes {
			break
		}
		w := f.Words[rng.next()%uint64(len(f.Words))]
		cost := w.Spaced
		if words == 0 {
			cost = w.Bare
		}
		if targetTokens > 0 && tokens+cost > targetTokens {
			w = one[rng.next()%uint64(len(one))]
			cost = 1
		}
		if words > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(w.W)
		tokens += cost
		words++
	}
	return b.String(), tokens, words
}

func (f File) oneTokenWords() []Word {
	var out []Word
	for _, w := range f.Words {
		if w.Bare == 1 && w.Spaced == 1 {
			out = append(out, w)
		}
	}
	return out
}

// Prompt is one generated prompt with its recorded counts.
type Prompt struct {
	Size
	Text string
}

// Prompt regenerates the named size and checks it against the record: the
// sha256 and the token count must match exactly.
func (f File) Prompt(name string) (Prompt, error) {
	for _, s := range f.Sizes {
		if s.Name != name {
			continue
		}
		text, tokens, words := f.Generate(s.TargetTokens, s.TargetBytes)
		sum := sha256.Sum256([]byte(text))
		if got := hex.EncodeToString(sum[:]); got != s.SHA256 || tokens != s.Tokens || words != s.Words {
			return Prompt{}, fmt.Errorf("fixture: size %q regenerated as %d tokens / %d words / %s, recorded %d / %d / %s", name, tokens, words, got, s.Tokens, s.Words, s.SHA256)
		}
		return Prompt{Size: s, Text: text}, nil
	}
	return Prompt{}, fmt.Errorf("fixture: no size %q (have %s)", name, strings.Join(f.SizeNames(), ", "))
}

// SizeNames lists the recorded sizes in order.
func (f File) SizeNames() []string {
	out := make([]string, 0, len(f.Sizes))
	for _, s := range f.Sizes {
		out = append(out, s.Name)
	}
	return out
}

// Standard is the size set the benchmark plan names (section 5.1).
var Standard = []Size{
	{Name: "200", TargetTokens: 200},
	{Name: "1k", TargetTokens: 1000},
	{Name: "2k", TargetTokens: 2000},
	{Name: "20k", TargetTokens: 20000},
	{Name: "100k", TargetTokens: 100000},
	{Name: "518kb", TargetBytes: 518 * 1000},
}

// Record fills in Words, Tokens, Bytes and SHA256 for each standard size from
// the current word list. It is what `gwbench fixture regen` writes back.
func (f File) Record() []Size {
	out := make([]Size, 0, len(Standard))
	for _, s := range Standard {
		text, tokens, words := f.Generate(s.TargetTokens, s.TargetBytes)
		sum := sha256.Sum256([]byte(text))
		s.Words, s.Tokens, s.Bytes, s.SHA256 = words, tokens, len(text), hex.EncodeToString(sum[:])
		out = append(out, s)
	}
	return out
}

// OutputText returns the mock's fixed completion: n tokens of one-token words
// (each " ok" is one cl100k_base token).
func OutputText(n int) string {
	if n <= 0 {
		return ""
	}
	return "ok" + strings.Repeat(" ok", n-1)
}
