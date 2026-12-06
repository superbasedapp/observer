package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// execGoVerbs: the go subcommands that compile a package, so a package
// whose Go file execs one of them against ./<dir> depends on <dir>'s whole
// import closure, not just on <dir> (S2 of the v1.49.0 round-3 review: the
// statusline and oneshot e2e tests and tests/hookbudget build ./cmd/observer,
// deploy/saas-ovh/platform-ca builds ./cmd/observer-cloud, and none of them
// imports what it builds).
var execGoVerbs = map[string]bool{"build": true, "run": true, "install": true, "test": true, "vet": true}

// execBuilds returns the module-relative package directories the package's
// Go files build by exec (execBuildTargets per file), sorted.
func execBuilds(dir, rel string, files []string, pkgDirs map[string]bool) ([]string, error) {
	fset := token.NewFileSet()
	set := map[string]bool{}
	for _, name := range files {
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("execBuilds: %w", err)
		}
		// Cheap filter: a file that never names the go tool builds nothing.
		if !bytes.Contains(src, []byte(`"go"`)) && !bytes.Contains(src, []byte("Command")) {
			continue
		}
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			// A file that does not parse fails safe: every ./ literal it
			// holds counts when it also names a go verb.
			f = nil
		}
		for _, t := range execBuildTargets(f, src, rel, pkgDirs) {
			set[t] = true
		}
	}
	res := make([]string, 0, len(set))
	for t := range set {
		res = append(res, t)
	}
	sort.Strings(res)
	return res, nil
}

// execBuildTargets returns the module-relative package directories a
// Go file builds by running the go tool, one call at a time:
//
//   - a call that names the go tool (an exec.Command or CommandContext
//     whose name is the literal "go", a path ending in /go, or a
//     non-literal such as a resolved gobin; or any call, a command(ctx,
//     dir, env, "go", ...) wrapper included, with a "go" literal among
//     its arguments) and whose first go subcommand literal after it
//     (inline slices and append calls included) is a compiling verb
//     (execGoVerbs) builds the "./<dir>" and "./<dir>/..." literals
//     that follow the verb in that call;
//   - when such a call names no ./ literal but passes a non-literal after
//     the verb (exec.Command("go", "build", "-o", out, t.pkg)), or is
//     exec.Command("go", args...) with no verb literal at all, every ./
//     literal of the file counts (the targets live in a table or a
//     slice);
//   - an exec call whose name is not a literal and that has no verb
//     literal (exec.CommandContext(ctx, name, args...) inside a wrapper)
//     builds nothing itself: its callers are scanned instead.
//
// A ./ literal is taken from the module root (where such tests set
// cmd.Dir) and from the package's own directory, except a bare "./...",
// taken from the package's own directory only; a "/..." suffix takes
// every package under the directory. A file that does not parse (f ==
// nil) fails safe: every ./ literal counts when its text holds a "go"
// literal and a compiling verb literal. Known limit: an exec of a
// non-literal go binary with its verb in a slice built elsewhere is not
// seen (TestExecBuildReadersFindTheKnownReaders pins the readers there
// are).
func execBuildTargets(f *ast.File, src []byte, rel string, pkgDirs map[string]bool) []string {
	var lits []string
	fileWide := false
	if f == nil {
		text := string(src)
		if !strings.Contains(text, `"go"`) {
			return nil
		}
		for v := range execGoVerbs {
			if strings.Contains(text, strconv.Quote(v)) {
				fileWide = true
			}
		}
		if !fileWide {
			return nil
		}
		lits = strings.Split(text, `"`)
	} else {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			callLits, wide := callBuildTargets(call)
			lits = append(lits, callLits...)
			fileWide = fileWide || wide
			return true
		})
		if fileWide {
			lits = nil
			ast.Inspect(f, func(n ast.Node) bool {
				if e, ok := n.(ast.Expr); ok {
					if s, ok := stringLit(e); ok {
						lits = append(lits, s)
					}
				}
				return true
			})
		}
	}
	set := map[string]bool{}
	for _, s := range lits {
		if !strings.HasPrefix(s, "./") {
			continue
		}
		bases := []string{".", rel}
		if s == "./..." {
			// The whole tree below the working directory: only the
			// package's own, where a test with no cmd.Dir runs. From the
			// module root it is nearly always a fixture module's
			// (tools/testrunner's bootstrap test builds one).
			bases = []string{rel}
		}
		for _, base := range bases {
			for _, t := range packagesAt(path.Join(base, s), pkgDirs) {
				set[t] = true
			}
		}
	}
	res := make([]string, 0, len(set))
	for t := range set {
		res = append(res, t)
	}
	sort.Strings(res)
	return res
}

// flatArg is one argument of a call flattened in source order: a string
// literal as itself (inline slices and append calls give theirs), any
// other argument as a non-literal.
type flatArg struct {
	s   string
	lit bool
}

func flatten(args []ast.Expr) []flatArg {
	var flat []flatArg
	for _, a := range args {
		if s, ok := stringLit(a); ok {
			flat = append(flat, flatArg{s, true})
			continue
		}
		inner := 0
		ast.Inspect(a, func(n ast.Node) bool {
			if e, ok := n.(ast.Expr); ok {
				if s, ok := stringLit(e); ok {
					flat = append(flat, flatArg{s, true})
					inner++
				}
			}
			return true
		})
		if inner == 0 {
			flat = append(flat, flatArg{})
		}
	}
	return flat
}

// callBuildTargets applies execBuildTargets' rules to one call: the ./
// literals it builds, or wide when the file's ./ literals must count.
func callBuildTargets(call *ast.CallExpr) (lits []string, wide bool) {
	args := call.Args
	isExec := false
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		switch sel.Sel.Name {
		case "Command":
			isExec = true
		case "CommandContext":
			isExec = true
			if len(args) > 0 {
				args = args[1:]
			}
		}
	}
	var flat []flatArg
	goAt := -1
	if isExec && len(args) > 0 && isGoTool(args[0]) {
		// The name is one argument even when it is a call
		// (filepath.Join(goroot, "bin", "go")).
		flat = append([]flatArg{{}}, flatten(args[1:])...)
		goAt = 0
	} else {
		flat = flatten(args)
		for i, a := range flat {
			if a.lit && a.s == "go" {
				goAt = i
				break
			}
		}
	}
	if goAt < 0 {
		return nil, false
	}
	verbAt := -1
	for i := goAt + 1; i < len(flat); i++ {
		if flat[i].lit && goSubcommands[flat[i].s] {
			verbAt = i
			break
		}
	}
	if verbAt < 0 {
		// exec.Command("go", args...): the verb is in the slice. A
		// non-literal name with no verb is a wrapper: its callers count.
		if _, lit := stringLit(args[0]); isExec && lit && goAt == 0 && call.Ellipsis.IsValid() {
			return nil, true
		}
		return nil, false
	}
	if !execGoVerbs[flat[verbAt].s] {
		return nil, false
	}
	nonLit := false
	for _, a := range flat[verbAt+1:] {
		switch {
		case a.lit && strings.HasPrefix(a.s, "./"):
			lits = append(lits, a.s)
		case !a.lit:
			nonLit = true
		}
	}
	if len(lits) == 0 && (nonLit || call.Ellipsis.IsValid()) {
		return nil, true
	}
	return lits, false
}

// packagesAt resolves a cleaned relative pattern to the package
// directories it names: the directory itself, or with a "/..." suffix
// every package directory under it.
func packagesAt(p string, pkgDirs map[string]bool) []string {
	if d, ok := strings.CutSuffix(p, "/..."); ok || p == "..." {
		if p == "..." {
			d = "."
		}
		var res []string
		for pd := range pkgDirs {
			if d == "." || pd == d || strings.HasPrefix(pd, d+"/") {
				res = append(res, pd)
			}
		}
		return res
	}
	if pkgDirs[p] {
		return []string{p}
	}
	return nil
}

// goSubcommands: every go subcommand, so a call whose first is not a
// compiling one (go list, go env, go mod) builds nothing.
var goSubcommands = map[string]bool{
	"bug": true, "build": true, "clean": true, "doc": true, "env": true, "fix": true, "fmt": true,
	"generate": true, "get": true, "install": true, "list": true, "mod": true, "work": true,
	"run": true, "telemetry": true, "test": true, "tool": true, "version": true, "vet": true,
}

// isGoTool: the literal "go", a literal path ending in /go or \go.exe, or
// any non-literal expression (a variable holding the resolved go binary).
// A non-literal name that runs another tool is caught only when a go verb
// literal follows it, and its ./ targets must still be package dirs, so
// the over-match is small and fails toward more testing.
func isGoTool(e ast.Expr) bool {
	s, ok := stringLit(e)
	if !ok {
		return true
	}
	return s == "go" || strings.HasSuffix(s, "/go") || strings.HasSuffix(s, `\go.exe`) || strings.HasSuffix(s, "/go.exe")
}

func stringLit(e ast.Expr) (string, bool) {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	return s, err == nil
}

// execBuildReaders returns the module-relative directories of the packages
// whose Go files build a package by exec (execBuilds) whose import closure
// (closure: import path -> the deps of every listed variant of it, tests
// included) holds a changed package (changedImports), or that builds a
// changed package itself.
func execBuildReaders(root, module string, pkgs []pkgInfo, pkgDirs map[string]bool, closure map[string][]string, changedImports map[string]bool) ([]string, error) {
	var res []string
	for _, p := range pkgs {
		targets, err := execBuilds(filepath.Join(root, filepath.FromSlash(p.rel)), p.rel, p.files, pkgDirs)
		if err != nil {
			return nil, err
		}
		if builtChanged(module, targets, closure, changedImports) {
			res = append(res, p.rel)
		}
	}
	sort.Strings(res)
	if len(res) > 0 {
		fmt.Fprintf(os.Stderr, "cipkgs: %d package(s) build a changed package by exec: %s\n", len(res), strings.Join(res, " "))
	}
	return res, nil
}

func builtChanged(module string, targets []string, closure map[string][]string, changedImports map[string]bool) bool {
	for _, t := range targets {
		ip := importPath(module, t)
		if changedImports[ip] {
			return true
		}
		for _, d := range closure[ip] {
			if changedImports[d] {
				return true
			}
		}
	}
	return false
}

// buildClosure maps each listed package's import path to the deps of every
// variant go list -test printed for it (the package, its internal and
// external test packages), so a go test target counts its test imports
// too.
func buildClosure(ls []listed) map[string][]string {
	res := map[string][]string{}
	for _, l := range ls {
		owner := l.ImportPath
		if l.ForTest != "" {
			owner = l.ForTest
		}
		if strings.HasSuffix(owner, ".test") {
			continue
		}
		res[owner] = append(res[owner], l.Deps...)
	}
	return res
}
