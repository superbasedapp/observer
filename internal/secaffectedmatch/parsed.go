package secaffectedmatch

// Parsed is the part of one file's parse the matcher reads: the
// definitions, the import sites and the call sites, each with its byte
// offset in the source. It is the matcher's own shape, filled by the
// caller from the code-intelligence parser (internal/secaffectedparse).
// The matcher never imports the parser, so a build without code
// intelligence (-tags sbo_omit_codeintel) leaves the parser out and the
// node answers "not checked: the parser is not part of this build".
type Parsed struct {
	Nodes   []Node
	Imports []Import
	Calls   []Call
}

// Node is one definition (a function, method or class).
type Node struct {
	// Kind is the definition's kind ("function", "method", "class", ...).
	Kind string
	Name string
	// Signature is the definition's first line as the parser read it.
	Signature string
	// StartByte and EndByte are the exact span; EndByte is 0 when the
	// parser had only an approximate one.
	StartByte, EndByte int
}

// Import is one import site.
type Import struct {
	// Path is the module or package specifier as written.
	Path      string
	StartByte int
}

// Call is one call site.
type Call struct {
	// Name is the callee's last name ("extract" in tar.extract()).
	Name string
	// Enclosing is the index in Parsed.Nodes of the definition the call
	// sits in, -1 at the top level.
	Enclosing int
	StartLine int
	StartByte int
}

// The parser grammars the matcher asks for (LangOf, ExtraQueries). They
// are the code-intelligence language names; internal/secaffectedparse
// pins them against its table.
const (
	GrammarJavaScript = "javascript"
	GrammarJSX        = "jsx"
	GrammarTypeScript = "typescript"
	GrammarTSX        = "tsx"
	GrammarPython     = "python"
)
