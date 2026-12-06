package api_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestProviderClockOffsetComesOnlyFromTheCodeExchange pins STEPUP-3's
// accepted residual (v1.49.0 r6 A-2). identity.Identity.ProviderClockOffset
// is the token's iat less now: AuthKit's clock lag only for a token minted
// moments ago, and also the token's AGE for an older one. A forced leg uses a
// lag twice: it widens the before-start check
// (store.ForcedLegReauthenticated, store.WithProviderClockOffset) and, once
// the leg passes, moves the recorded sign-in time onto our clock
// (store.StepUpSignedInAt, the store's forced_provider_auth_time_on_our_clock
// row). An old token passed in would relax the check and freshen the time by
// its age, up to store.ProviderMaxClockOffset. That is bounded because the
// offset is read from exactly one kind of token: the one the portal's AuthKit
// callback has just obtained from its own code exchange. This test fails if
// the offset (or one of the three store calls that take it) is read anywhere
// else in the cloud server, or if those readers are reached from anywhere
// but that callback, after the exchange.
func TestProviderClockOffsetComesOnlyFromTheCodeExchange(t *testing.T) {
	const callback = "handleWorkOSCallback"
	readers := map[string]bool{"completeWorkOSLogin": true, "completeStepUp": true}
	offsetTakers := map[string]bool{
		"ForcedLegReauthenticated": true, "WithProviderClockOffset": true, "StepUpSignedInAt": true,
	}

	root := ".." // internal/cloudserver
	fset := token.NewFileSet()
	var found []string
	callers := map[string][]string{} // reader -> enclosing funcs that call it
	var callbackBody *ast.BlockStmt
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		// The identity package computes and declares the field; the store
		// package receives it through the three calls this test pins.
		if strings.HasSuffix(dir, "/identity") || strings.HasSuffix(dir, "/store") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Name.Name == callback && strings.HasSuffix(dir, "/api") {
				callbackBody = fn.Body
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				name := sel.Sel.Name
				if name == "ProviderClockOffset" || offsetTakers[name] {
					found = append(found, filepath.ToSlash(path)+":"+fn.Name.Name+":"+name)
				}
				if readers[name] {
					callers[name] = append(callers[name], fn.Name.Name)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(found)
	if len(found) == 0 {
		t.Fatal("found no reader of ProviderClockOffset: the scan is broken")
	}
	for _, f := range found {
		parts := strings.Split(f, ":")
		if !strings.HasSuffix(parts[0], "/api/portalauth.go") || !readers[parts[1]] {
			t.Errorf("%s reads the provider clock offset outside the AuthKit callback's readers %v", f, readers)
		}
	}
	for r := range readers {
		got := callers[r]
		if len(got) != 1 || got[0] != callback {
			t.Errorf("%s is called from %v, want only %s (the code exchange's callback)", r, got, callback)
		}
	}
	// In the callback, the identity those readers get is the code exchange's
	// own access token, verified: accessToken, ... := s.exchangeWorkOSCode(...)
	// then s.verifier.Verify(ctx, accessToken).
	if callbackBody == nil {
		t.Fatalf("%s not found", callback)
	}
	exchanged := ""
	verifiedExchanged := false
	ast.Inspect(callbackBody, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			return true
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "exchangeWorkOSCode":
			if id, ok := as.Lhs[0].(*ast.Ident); ok {
				exchanged = id.Name
			}
		case "Verify":
			if len(call.Args) == 2 {
				if id, ok := call.Args[1].(*ast.Ident); ok && exchanged != "" && id.Name == exchanged {
					verifiedExchanged = true
				}
			}
		}
		return true
	})
	if !verifiedExchanged {
		t.Errorf("%s does not verify the access token its own exchangeWorkOSCode returned", callback)
	}
}
