// Package docextract turns the bytes of a file a request carries (a PDF, an
// office document, an e-book, rich text, HTML or a plain-text kind) into the
// text an admission check reads (operator ruling RU-5, v1.49 lane files).
//
// It is the one parser of untrusted documents on the AI gateway's request
// path, so it is built to fail closed:
//
//   - Every result has a closed Status (read, partial, unsupported,
//     malformed, encrypted, too_large) and, for anything short of a full
//     read, a closed Reason. A caller treats anything but StatusRead as
//     content the check did not fully read.
//   - Every input is bounded (Limits): input bytes, decompressed bytes, zip
//     entries, parts and pages, PDF objects and nesting, XML depth,
//     extracted characters and wall time. A bound reached part way through
//     yields StatusPartial with the bound's name; a hostile or broken file
//     yields StatusMalformed.
//   - Nothing is executed or fetched: no external entity, no DTD expansion
//     (encoding/xml in strict mode, entity declarations refused), no font,
//     no remote image or linked part, no embedded script.
//   - Pure Go, no CGO, no new module: the standard library (archive/zip,
//     encoding/xml, compress/*) plus golang.org/x/net/html's tokenizer and
//     golang.org/x/text's single-byte code pages, both already in go.mod.
//     The PDF reader is this package's own minimal content-stream text
//     extractor (pdf*.go).
//
// The package never returns the file's bytes, and its Reason and Status
// values are content-free, so a caller may record them.
//
// Imports: pure (no database/sql, net/http or fsnotify; imports_test.go).
package docextract
