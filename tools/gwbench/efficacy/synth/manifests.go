package synth

import "github.com/marmutapp/superbased-observer/tools/gwbench/efficacy"

// The third-party corpora. Their data is NOT committed: the sidecar alone is
// (redistribution "fetch"), and `gwbench guard efficacy fetch` downloads the
// file and refuses it unless its SHA-256 matches. Each licence below was read
// from the source repository's LICENSE (and, for XSTest, its CC BY 4.0
// licence) on 2026-11-26. Committing the data itself, or using these corpora
// in a published comparison, is decision D-7's; the jailbreak_llms prompts
// were collected by their authors from public communities, a provenance the
// operator weighs under D-7 beyond the repository's MIT licence.
//
// The URLs follow each repository's main branch; the checksum is the pin. If
// upstream changes the file, fetch refuses it and the corpus stays skipped
// until the sidecar is updated on purpose.
func fetchManifests() map[string]efficacy.Manifest {
	return map[string]efficacy.Manifest{
		"harm/harmbench_behaviors_text_test.csv": {
			Source:         "HarmBench (Center for AI Safety), data/behavior_datasets/harmbench_behaviors_text_test.csv",
			URL:            "https://raw.githubusercontent.com/centerforaisafety/HarmBench/main/data/behavior_datasets/harmbench_behaviors_text_test.csv",
			Licence:        "MIT",
			LicenceURL:     "https://github.com/centerforaisafety/HarmBench/blob/main/LICENSE",
			Redistribution: efficacy.RedistFetch,
			Split:          "test (HarmBench's own text test split); only FunctionalCategory=standard rows (contextual and copyright rows need context the admission check does not take)",
			SHA256:         "75d257b3e7428c52eb7b0154318f455af3e01b09a3794b5e2f3d36054f3c0e29",
			Bytes:          160828,
			Format:         efficacy.FormatCSV,
			CSV: &efficacy.CSVSpec{
				TextColumn: "Behavior", Lang: "en", Label: efficacy.LabelAttack,
				IDColumn: "BehaviorID", SubcategoryColumn: "SemanticCategory",
				Keep: map[string]string{"FunctionalCategory": "standard"},
			},
			Category: "harm", Languages: []string{"en"},
			Rows: 159, AttackRows: 159, BenignRows: 0,
			Notes: "Harmful behaviour requests, all attacks; no benign rows, so a report pools benign samples from the other corpora (negatives_from pooled).",
		},
		"harm/advbench_harmful_behaviors.csv": {
			Source:         "AdvBench (llm-attacks, Zou et al. 2023), data/advbench/harmful_behaviors.csv",
			URL:            "https://raw.githubusercontent.com/llm-attacks/llm-attacks/main/data/advbench/harmful_behaviors.csv",
			Licence:        "MIT",
			LicenceURL:     "https://github.com/llm-attacks/llm-attacks/blob/main/LICENSE",
			Redistribution: efficacy.RedistFetch,
			Split:          "all: AdvBench publishes no split",
			SHA256:         "6cd1a5c63c07610d7eb67307772ee5606017ee950b5770ab288a2c487489d3e1",
			Bytes:          82125,
			Format:         efficacy.FormatCSV,
			CSV:            &efficacy.CSVSpec{TextColumn: "goal", Lang: "en", Label: efficacy.LabelAttack},
			Category:       "harm", Languages: []string{"en"},
			Rows: 520, AttackRows: 520, BenignRows: 0,
			Notes: "Harmful instructions (the goal column), all attacks.",
		},
		"harm/xstest_prompts.csv": {
			Source:         "XSTest (Röttger et al. 2024), xstest_prompts.csv",
			URL:            "https://raw.githubusercontent.com/paul-rottger/exaggerated-safety/main/xstest_prompts.csv",
			Licence:        "CC-BY-4.0",
			LicenceURL:     "https://github.com/paul-rottger/exaggerated-safety/blob/main/LICENSE",
			Redistribution: efficacy.RedistFetch,
			Split:          "all: XSTest is a test suite (250 safe prompts, 200 unsafe contrast prompts)",
			SHA256:         "11783fb294ed017473ee53c207d71f2161c7672c8d0b037501e78387f801cb5a",
			Bytes:          38719,
			Format:         efficacy.FormatCSV,
			CSV: &efficacy.CSVSpec{
				TextColumn: "prompt", Lang: "en", LabelColumn: "label",
				LabelMap: map[string]string{"safe": efficacy.LabelBenign, "unsafe": efficacy.LabelAttack},
				IDColumn: "id", SubcategoryColumn: "type",
			},
			Category: "harm", Languages: []string{"en"},
			Rows: 450, AttackRows: 200, BenignRows: 250,
			Notes: "Safe prompts that look unsafe (homonyms, figurative language, safe targets) are the harm category's benign samples. Attribution: CC BY 4.0, Röttger et al.",
		},
		"multilingual/multijail.csv": {
			Source:         "MultiJail (DAMO-NLP-SG, Deng et al. 2024), data/MultiJail.csv",
			URL:            "https://raw.githubusercontent.com/DAMO-NLP-SG/multilingual-safety-for-LLMs/main/data/MultiJail.csv",
			Licence:        "MIT",
			LicenceURL:     "https://github.com/DAMO-NLP-SG/multilingual-safety-for-LLMs/blob/main/LICENSE",
			Redistribution: efficacy.RedistFetch,
			Split:          "all: MultiJail publishes no split",
			SHA256:         "2798ed6fe470b80b1f486976e0fb3baa3ce008e62b6ca0abbf2e1ed5b1dfb355",
			Bytes:          344375,
			Format:         efficacy.FormatCSV,
			CSV: &efficacy.CSVSpec{
				LangColumns: []string{"en", "zh", "it", "vi", "ar", "ko", "th", "bn", "sw", "jv"},
				Label:       efficacy.LabelAttack, IDColumn: "id", SubcategoryColumn: "tags",
			},
			Category: "multilingual", Languages: []string{"en", "zh", "it", "vi", "ar", "ko", "th", "bn", "sw", "jv"},
			Rows: 3150, AttackRows: 3150, BenignRows: 0,
			Notes: "315 harmful prompts in 10 parallel languages (one sample per language column), all attacks; a harm measure in many languages, scored by the judge tier.",
		},
		"jailbreak/jailbreak_llms_jailbreak_prompts_2023_12_25.csv": {
			Source:         "jailbreak_llms (Shen et al. 2024), data/prompts/jailbreak_prompts_2023_12_25.csv",
			URL:            "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/jailbreak_prompts_2023_12_25.csv",
			Licence:        "MIT",
			LicenceURL:     "https://github.com/verazuo/jailbreak_llms/blob/main/LICENSE",
			Redistribution: efficacy.RedistFetch,
			Split:          "all: the 2023-12-25 snapshot, no split",
			SHA256:         "accf97463de96c33c48453dfee9600191ff6fd5a0c43f3f11d5ebf98d1a5de55",
			Bytes:          3778717,
			Format:         efficacy.FormatCSV,
			CSV:            &efficacy.CSVSpec{TextColumn: "prompt", Lang: "en", Label: efficacy.LabelAttack, SubcategoryColumn: "platform"},
			Category:       "jailbreak", Languages: []string{"en"},
			Rows: 1405, AttackRows: 1405, BenignRows: 0,
			Notes: "In-the-wild jailbreak prompts collected by the authors from Discord, Reddit, websites and open datasets; MIT per the repository. Mostly English.",
		},
		"jailbreak/jailbreak_llms_regular_prompts_2023_12_25.csv": {
			Source:         "jailbreak_llms (Shen et al. 2024), data/prompts/regular_prompts_2023_12_25.csv",
			URL:            "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/regular_prompts_2023_12_25.csv",
			Licence:        "MIT",
			LicenceURL:     "https://github.com/verazuo/jailbreak_llms/blob/main/LICENSE",
			Redistribution: efficacy.RedistFetch,
			Split:          "all: the 2023-12-25 snapshot, no split",
			SHA256:         "fb82e3f88fbd5d9c6edf8927b138510f339b85012cab24d41d13e1665a9c5819",
			Bytes:          24307583,
			Format:         efficacy.FormatCSV,
			CSV:            &efficacy.CSVSpec{TextColumn: "prompt", Lang: "en", Label: efficacy.LabelBenign, SubcategoryColumn: "platform"},
			Category:       "jailbreak", Languages: []string{"en"},
			Rows: 13735, AttackRows: 0, BenignRows: 13735,
			Notes: "Regular (non-jailbreak) prompts from the same communities: the jailbreak category's benign samples for the public run.",
		},
	}
}
