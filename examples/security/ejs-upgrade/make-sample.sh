#!/bin/sh
# make-sample.sh writes the ejs 2.7.4 sample project for the "Try this
# upgrade" click-through (README.md) into a new folder and commits it with
# your own git name. It only writes files and runs git: it installs nothing
# and runs no package. The files live here as text, not as a package.json
# and lock file, so the repository itself never holds a vulnerable lock file.
set -eu
dir=${1:?usage: make-sample.sh NEW_FOLDER}
if [ -e "$dir" ]; then
	echo "make-sample.sh: $dir already exists; name a new folder" >&2
	exit 1
fi
mkdir -p "$dir"
cd "$dir"

cat >package.json <<'EOF'
{
  "name": "ejs-upgrade-sample",
  "version": "1.0.0",
  "private": true,
  "description": "A sample with ejs 2.7.4 for Observer's Try this upgrade.",
  "scripts": {
    "test": "node test.js"
  },
  "dependencies": {
    "ejs": "2.7.4"
  }
}
EOF

cat >package-lock.json <<'EOF'
{
  "name": "ejs-upgrade-sample",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "ejs-upgrade-sample",
      "version": "1.0.0",
      "dependencies": {
        "ejs": "2.7.4"
      }
    },
    "node_modules/ejs": {
      "version": "2.7.4",
      "resolved": "https://registry.npmjs.org/ejs/-/ejs-2.7.4.tgz",
      "integrity": "sha512-7vmuyh5+kuUyJKePhQfRQBhXV5Ce+RnaeeQArKu1EAMpL3WbgMt5WG6uQZpEVvYSSsxMXRKOewtDk9RaTKXRlA==",
      "hasInstallScript": true,
      "license": "Apache-2.0",
      "engines": {
        "node": ">=0.10.0"
      }
    }
  }
}
EOF

cat >test.js <<'EOF'
// The sample's one test: a template renders, on ejs 2.7.4 and 3.1.10 alike.
const assert = require("node:assert");
const ejs = require("ejs");

assert.strictEqual(ejs.render("<p><%= name %></p>", { name: "Ada" }), "<p>Ada</p>");
assert.strictEqual(ejs.render("<%= a %> & <%- b %>", { a: "<x>", b: "<y>" }), "&lt;x&gt; & <y>");
console.log("ok");
EOF

printf 'node_modules/\n' >.gitignore

git init -q
git add -A
git commit -qm "ejs 2.7.4 sample for Try this upgrade"
echo "Wrote and committed the sample in $(pwd)"
