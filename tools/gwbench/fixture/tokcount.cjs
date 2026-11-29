// tokcount.cjs: OFFLINE fixture tool. Counts cl100k_base tokens for the
// gwbench prompt fixture with the gpt-tokenizer npm package (MIT), which
// bundles the cl100k_base ranks. It is never run by a test or a benchmark:
// it produced the counts recorded in fixture.json once, and it re-verifies
// them when the fixture changes.
//
//   mode "words": node tokcount.cjs words <gpt-tokenizer dir> <words.txt>
//     prints {"word":[bare, spaced], ...} as JSON.
//   mode "texts": node tokcount.cjs texts <gpt-tokenizer dir> <file>...
//     prints {"file": tokens, ...} for whole texts.
"use strict";
const fs = require("fs");
const path = require("path");
const [mode, pkgDir, ...files] = process.argv.slice(2);
const enc = require(path.join(pkgDir, "cjs", "encoding", "cl100k_base.js"));
const out = {};
if (mode === "words") {
  const words = fs.readFileSync(files[0], "utf8").split(/\s+/).filter(Boolean);
  for (const w of [...new Set(words)].sort()) {
    out[w] = [enc.encode(w).length, enc.encode(" " + w).length];
  }
} else if (mode === "texts") {
  for (const f of files) out[path.basename(f)] = enc.encode(fs.readFileSync(f, "utf8")).length;
} else {
  throw new Error("mode must be words or texts");
}
process.stdout.write(JSON.stringify(out, null, 1) + "\n");
