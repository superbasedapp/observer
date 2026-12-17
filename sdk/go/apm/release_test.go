package apm

// The add-on releases with the core of its own version: release.sh public
// tags sdk/go/apm/v<x.y.z> beside sdk/go/v<x.y.z>, at one commit, and the
// add-on's go.mod must require that core. Its `replace ../` serves builds in
// this repository only (Go ignores a replace outside the main module), so a
// require that lags the core's Version would hand users an older core
// without the internal/collect seam the add-on imports.

import (
	"encoding/json"
	"testing"

	superbased "github.com/superbasedapp/observer/sdk/go"
)

func TestAddonRequiresTheCoreOfItsVersion(t *testing.T) {
	const core = "github.com/superbasedapp/observer/sdk/go"
	var gomod struct {
		Require []struct{ Path, Version string }
		Replace []struct {
			Old struct{ Path string }
			New struct{ Path string }
		}
	}
	if err := json.Unmarshal([]byte(goTool(t, ".", "mod", "edit", "-json")), &gomod); err != nil {
		t.Fatal(err)
	}
	var required string
	for _, r := range gomod.Require {
		if r.Path == core {
			required = r.Version
		}
	}
	if want := "v" + superbased.Version; required != want {
		t.Errorf("sdk/go/apm/go.mod requires %s %q, want %q (the core's Version): raise it with the other SDK version sites", core, required, want)
	}
	local := false
	for _, r := range gomod.Replace {
		if r.Old.Path == core && r.New.Path == "../" {
			local = true
		}
	}
	if !local {
		t.Errorf("sdk/go/apm/go.mod has no `replace %s => ../`: builds in this repository must use the core beside it", core)
	}
}
