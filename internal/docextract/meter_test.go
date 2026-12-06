package docextract

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strings"
	"testing"
)

// meter_test.go - the guards that keep every reader on the one
// per-document meter (meter.go): a loop or an input-sized allocation added
// where the meter is not charged fails here, unless the function is
// registered below with the reason its loop is bounded without it.

// meterCalls are the meter's charging methods (and the helpers that charge
// it on a reader's behalf): a call to one of them, or to a function that
// makes one, is a metered step.
var meterCalls = map[string]bool{
	"tick": true, "tickN": true, "scanned": true, "hold": true, "copied": true,
	"inflate": true, "charge": true, "walked": true, "fit": true, "write": true,
}

// holdCalls are the calls that charge held bytes: a function that allocates
// a buffer sized by the input must make one.
var holdCalls = map[string]bool{"hold": true, "fit": true, "charge": true}

// exempt is one registry entry: how many loops of the function may charge
// nothing, and why each is bounded without the meter.
type exempt struct {
	loops int
	why   string
}

// unmeteredLoops are the functions allowed loops that charge nothing, each
// with the count of such loops and why they are bounded by a constant (or
// by a span the caller charges). A function with more unmetered loops than
// registered fails, and so does an entry whose count is now too high: the
// registry never goes stale. Loops bounded by a constant (i < 256), ranges
// over a literal and ranges over a package-level table need no entry.
var unmeteredLoops = map[string]exempt{
	"set":                 {1, "walks its argument list, constant at every call"},
	"attr":                {1, "walks one element's attributes, which the XML walk held"},
	"atoiBounded":         {1, "stops past hi (at most a few digits)"},
	"cutUTF8":             {1, "steps back at most utf8.UTFMax bytes"},
	"write":               {1, "steps back at most utf8.UTFMax bytes"},
	"decodeTextBytesUpTo": {1, "steps back at most utf8.UTFMax bytes"},
	"collapseSpace":       {1, "walks one token the HTML walk charged and held"},
	"firstNumber":         {1, "walks one entry name (held at open), at most 9 digits read"},
	"pathUnescape":        {1, "walks one href the walk held"},
	"objHeader":           {2, "walks at most a few header bytes before an obj keyword"},
	"beUint":              {1, "walks at most 4 bytes (codes are 1 to 4 bytes)"},
	"utf16Units":          {1, "walks one CMap destination of at most maxCMapDst bytes"},
	"utf16le":             {1, "walks a constant string"},
	"rtfControl":          {1, "a control word of at most 32 letters"},
	"extractRTF":          {1, "the text run scan, charged right after it (scanned(j-i))"},
	"decode":              {1, "assembles one code of at most 4 bytes"},
	"codeLen":             {1, "walks the CMap's code lengths (at most 4)"},
	"lookup":              {1, "decodes one destination of at most maxCMapDst bytes"},
	"index":               {2, "walks the CMap's kept ranges, each held as kept"},
	"bfRange":             {1, "walks at most the range's own codes of an array the CMap lexer held"},
	"bfRangeCost":         {1, "walks a destination array the CMap lexer held"},
	"pages":               {1, "walks the kept trailers (at most maxTrailers)"},
	"streamAfter":         {2, "skips the white space around a stream keyword: the index charges the span it then lexes"},
	"skipSpace":           {2, "a lexer byte scan: the lexer charges the bytes walked per token (walked)"},
	"token":               {1, "a lexer byte scan: the lexer charges the bytes walked per token (walked)"},
	"intAhead":            {1, "at most 10 digits"},
	"literal":             {1, "a lexer byte scan: the lexer charges the bytes walked per token (walked)"},
	"literalSpan":         {1, "a lexer byte scan, charged by its caller (scanned) before it keeps anything"},
	"name":                {2, "a lexer byte scan, charged per token by walked; the escaped copy is at most maxNameLen bytes"},
	"number":              {1, "a lexer byte scan, charged per token by walked"},
	"lzwDecode":           {1, "reads at most two bytes into the bit buffer"},
	"runLength":           {1, "repeats one byte at most 128 times, fitted first"},
	"unpredict":           {1, "reverses one row the outer loop charged (scanned(rowLen))"},
}

// pkgFiles parses the package's non-test sources.
func pkgFiles(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = f
	}
	return fset, files
}

// calledName is the name a call expression calls (x.M or M).
func calledName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// funcKey names a function declaration: its name (methods by their name
// alone, as the registry does).
func funcKey(fd *ast.FuncDecl) string { return fd.Name.Name }

// meteringFuncs is every function that charges the meter, directly or
// through a function that does (a fixpoint over the call graph by name).
// notMeteringNames are function names that never count as a meter charge
// however this package defines them. Functions are keyed by bare name, so a
// method sharing a standard-library interface method's name (meteredReader's
// Read) would otherwise make every r.Read(buf) loop over a flate, zlib or zip
// reader look metered (v1.49.0 gate-fix files review, should-fix 1).
var notMeteringNames = map[string]bool{"Read": true}

func meteringFuncs(files map[string]*ast.File) map[string]bool {
	calls := map[string][]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.CallExpr:
					calls[funcKey(fd)] = append(calls[funcKey(fd)], calledName(v))
				case *ast.AssignStmt:
					// A closure bound to a name: its calls are that name's.
					for i, r := range v.Rhs {
						fl, ok := r.(*ast.FuncLit)
						id, isID := v.Lhs[min(i, len(v.Lhs)-1)].(*ast.Ident)
						if !ok || !isID {
							continue
						}
						ast.Inspect(fl.Body, func(n ast.Node) bool {
							if c, ok := n.(*ast.CallExpr); ok {
								calls[id.Name] = append(calls[id.Name], calledName(c))
							}
							return true
						})
					}
				}
				return true
			})
		}
	}
	metering := map[string]bool{}
	for k := range meterCalls {
		metering[k] = true
	}
	for changed := true; changed; {
		changed = false
		for fn, cs := range calls {
			if metering[fn] || notMeteringNames[fn] {
				continue
			}
			for _, c := range cs {
				if metering[c] {
					metering[fn] = true
					changed = true
					break
				}
			}
		}
	}
	return metering
}

// meters reports whether n holds a call to a metering function.
func meters(n ast.Node, metering map[string]bool) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if c, ok := x.(*ast.CallExpr); ok && metering[calledName(c)] {
			found = true
		}
		return !found
	})
	return found
}

// TestEveryLoopIsMetered fails when a function of the package has a loop
// whose body (with its condition and post statement) charges nothing on
// the meter, unless the function is registered in unmeteredLoops; and when
// a registered function has no such loop (a stale entry). This is the
// registry check the round-5 LEAD design asks for: a new decoder, lexer or
// walker added without the meter fails here, not in a review round.
func TestEveryLoopIsMetered(t *testing.T) {
	fset, files := pkgFiles(t)
	metering := meteringFuncs(files)
	consts := pkgConsts(files)
	tables := pkgVars(files)
	unmetered := map[string][]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				var body ast.Node
				switch l := n.(type) {
				case *ast.ForStmt:
					if constBound(l, consts) {
						return true
					}
					body = l
				case *ast.RangeStmt:
					if _, lit := l.X.(*ast.CompositeLit); lit {
						return true
					}
					if id, ok := l.X.(*ast.Ident); ok && tables[id.Name] {
						return true
					}
					body = l
				default:
					return true
				}
				if !meters(body, metering) {
					unmetered[funcKey(fd)] = append(unmetered[funcKey(fd)], fset.Position(n.Pos()).String())
				}
				return true
			})
		}
	}
	var bad []string
	for fn, at := range unmetered {
		if len(at) > unmeteredLoops[fn].loops {
			bad = append(bad, fmt.Sprintf("%s (%d unmetered, %d registered) at %s", fn, len(at), unmeteredLoops[fn].loops, strings.Join(at, ", ")))
		}
	}
	sort.Strings(bad)
	for _, b := range bad {
		t.Errorf("unmetered loop in %s: charge the meter (meter.go) in the loop, or register it in unmeteredLoops with why it is bounded", b)
	}
	var stale []string
	for fn, e := range unmeteredLoops {
		if len(unmetered[fn]) < e.loops {
			stale = append(stale, fmt.Sprintf("%s (registered %d, found %d)", fn, e.loops, len(unmetered[fn])))
		}
	}
	sort.Strings(stale)
	for _, s := range stale {
		t.Errorf("unmeteredLoops over-counts %s: lower or remove the entry", s)
	}
}

// constBound reports a loop whose condition compares a counter against a
// constant (i < 256), alone or as one operand of a chain of &&: bounded
// whatever the input.
func constBound(l *ast.ForStmt, consts map[string]bool) bool {
	return constCond(l.Cond, consts)
}

func constCond(e ast.Expr, consts map[string]bool) bool {
	c, ok := e.(*ast.BinaryExpr)
	if !ok {
		return false
	}
	switch c.Op {
	case token.LAND:
		return constCond(c.X, consts) || constCond(c.Y, consts)
	case token.LSS, token.LEQ:
		_, isID := c.X.(*ast.Ident)
		return isID && constExpr(c.Y, consts)
	}
	return false
}

// pkgVars is every package-level variable (the package's tables).
func pkgVars(files map[string]*ast.File) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, s := range gd.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					out[n.Name] = true
				}
			}
		}
	}
	return out
}

// pkgConsts is every constant the package declares.
func pkgConsts(files map[string]*ast.File) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, s := range gd.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					out[n.Name] = true
				}
			}
		}
	}
	return out
}

// constExpr reports an expression built from literals and the package's
// constants alone.
func constExpr(e ast.Expr, consts map[string]bool) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return consts[v.Name]
	case *ast.BinaryExpr:
		return constExpr(v.X, consts) && constExpr(v.Y, consts)
	case *ast.ParenExpr:
		return constExpr(v.X, consts)
	}
	return false
}

// unheldMakes are the functions allowed a make sized by a non-constant
// without a hold, each with why the size is bounded.
var unheldMakes = map[string]string{
	"MediaTypes": "sized by the constant media type table",
	"set":        "sized by its constant argument list",
	"utf16le":    "sized by a constant string",
	"utf16Units": "one CMap destination of at most maxCMapDst bytes",
	"bfRange":    "at most the range's codes of an array the CMap lexer held",
}

// TestInputSizedAllocationsAreHeld fails when a function makes a slice or
// map sized by a non-constant (an input length, a declared count) without
// a hold on the meter, unless registered in unheldMakes; and when a
// registered function no longer does.
func TestInputSizedAllocationsAreHeld(t *testing.T) {
	fset, files := pkgFiles(t)
	consts := pkgConsts(files)
	unheld := map[string][]string{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			holds := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok && holdCalls[calledName(c)] {
					holds = true
				}
				return true
			})
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok || calledName(c) != "make" || len(c.Args) < 2 {
					return true
				}
				for _, a := range c.Args[1:] {
					if !constExpr(a, consts) && !holds {
						unheld[funcKey(fd)] = append(unheld[funcKey(fd)], fset.Position(c.Pos()).String())
					}
				}
				return true
			})
		}
	}
	for fn, at := range unheld {
		if _, ok := unheldMakes[fn]; !ok {
			t.Errorf("make sized by the input in %s at %s with no hold: hold it on the meter first, or register it in unheldMakes", fn, strings.Join(at, ", "))
		}
	}
	for fn := range unheldMakes {
		if _, ok := unheld[fn]; !ok {
			t.Errorf("unheldMakes names %s, which has no unheld make: remove the entry", fn)
		}
	}
}

// TestDeadlineReadOnlyByTheMeter fails when any file but meter.go reads
// the clock or the deadline (withDefaults, which sets them, aside): every
// reader asks the meter, so none decides on its own how often to look.
func TestDeadlineReadOnlyByTheMeter(t *testing.T) {
	_, files := pkgFiles(t)
	for name, f := range files {
		if name == "meter.go" {
			continue
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name.Name == "withDefaults" {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && (s.Sel.Name == "Deadline" || s.Sel.Name == "Now") {
					t.Errorf("%s: %s reads %s: ask the meter (tick) instead", name, fd.Name.Name, s.Sel.Name)
				}
				return true
			})
		}
	}
}
