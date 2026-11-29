package synth

import (
	"fmt"

	"github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"
)

// GeneratorPII names the generator of the synthetic PII corpus's load-time
// values: Manifest.Generated on pii/synthetic.jsonl.
const GeneratorPII = "synth/pii"

// generators maps a Manifest.Generated name to the generated file whose
// records carry the values its placeholders stand for.
var generators = map[string]func() dataFile{
	GeneratorPII: piiSynthetic,
}

// Expand returns the corpora with every placeholder filled: for each present
// corpus whose Manifest.Generated names a generator here, each sample that
// carries a placeholder gets the generator's sentence with its value. The
// input is not modified. A sample whose committed text differs from the
// generator's, a placeholder the generator does not know, or a generated
// sample left unfilled is an error: the scored values are always exactly the
// generator's (lead ruling L-225).
func Expand(corpora []efficacy.Corpus) ([]efficacy.Corpus, error) {
	out := make([]efficacy.Corpus, len(corpora))
	copy(out, corpora)
	for i := range out {
		c := &out[i]
		if c.Manifest.Generated == "" || !c.Present {
			continue
		}
		gen, ok := generators[c.Manifest.Generated]
		if !ok {
			return nil, fmt.Errorf("synth.Expand %s: unknown generator %q", c.Path, c.Manifest.Generated)
		}
		f := gen()
		if f.path != c.Path {
			return nil, fmt.Errorf("synth.Expand %s: generator %q writes %s", c.Path, c.Manifest.Generated, f.path)
		}
		want := map[string]record{}
		for _, r := range f.records {
			if r.full != "" {
				want[r.ID] = r
			}
		}
		samples := make([]efficacy.Sample, len(c.Samples))
		copy(samples, c.Samples)
		filled := 0
		for j := range samples {
			s := &samples[j]
			r, generated := want[s.ID]
			if !efficacy.HasPlaceholder(s.Text) {
				if generated {
					return nil, fmt.Errorf("synth.Expand %s: sample %s carries no placeholder (regenerate: go run ./tools/gwbench guard efficacy synth)", c.Path, s.ID)
				}
				continue
			}
			if !generated || r.Text != s.Text {
				return nil, fmt.Errorf("synth.Expand %s: sample %s does not match the generator (regenerate: go run ./tools/gwbench guard efficacy synth)", c.Path, s.ID)
			}
			s.Text = r.full
			filled++
		}
		if filled != len(want) {
			return nil, fmt.Errorf("synth.Expand %s: filled %d of the generator's %d values", c.Path, filled, len(want))
		}
		c.Samples = samples
	}
	return out, nil
}

// Load reads the corpus tree with efficacy.Load and fills its placeholders
// with Expand: the corpora as a scorer must see them. The in-tree efficacy
// tests load through it.
func Load(root string) ([]efficacy.Corpus, error) {
	corpora, err := efficacy.Load(root)
	if err != nil {
		return nil, err
	}
	return Expand(corpora)
}
