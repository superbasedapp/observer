// Package fixture is gwbench's prompt fixture: deterministic prompt texts at
// fixed cl100k_base token counts (200, 1k, 2k, 20k, 100k tokens) plus the
// ~518 KB large-body prompt, with no tokenizer at run time (benchmark plan
// section 6.1).
//
// The texts are generated from a recorded word list and seed. Each word's
// cl100k_base token count was counted once, offline, with tokcount.cjs and is
// stored in fixture.json; the totals and the sha256 of every generated text
// are stored there too, and the tests regenerate each text and check both,
// so a changed generator or word list fails loudly.
package fixture
