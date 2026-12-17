// Package secaffectedmatch is the node's affected-functions matcher (wave 3
// of the affected-functions work, docs/affected-functions.md): given an
// app's JavaScript, TypeScript and Python files, already parsed by the
// in-tree tree-sitter backend, and one advisory's function list
// (internal/secaffected), it answers whether the app calls a listed
// function.
//
// It follows the import, not only the name: the app must import one of the
// list's modules (an ES import with or without a rename, require with or
// without destructuring, `import x = require()`, `from m import a as b`,
// `import m.n as k`, a star import, or a re-export inside the app) and then
// call the listed function on what it imported, on an instance made from
// it, or through a subclass of an imported class.
//
// The answer is one of three: Called (the file, line and function), or
// NoCallFound (the app imports the package and no listed call was found),
// or NotImported. NoCallFound is never "not affected": a list ranks a
// finding and never hides, closes or lowers one (internal/secreach applies
// the answer).
//
// The package is pure: it reads no file, runs nothing and makes no
// request. The files and their parse results are handed in.
package secaffectedmatch
