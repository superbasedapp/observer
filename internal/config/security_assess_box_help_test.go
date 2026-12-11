package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config/schema"
)

// TestBoxMinIsolationHelpSaysTheDefaultMayNeedATier pins the one sentence the
// setting's help carries (the config annotation, read back through the generated
// schema the Settings page and `observer config` use): the default "hw_vm" may need
// a plan or tier on the sandbox that offers hardware virtual machine boxes, a run
// that cannot get one ends before any file is copied, and the two weaker values are
// named as where to lower it. It says "may need", never that a plan is required,
// because the tier rules are the sandbox's.
func TestBoxMinIsolationHelpSaysTheDefaultMayNeedATier(t *testing.T) {
	t.Parallel()
	var doc struct {
		Leaves []struct {
			Path string `json:"path"`
			Help string `json:"help"`
		} `json:"leaves"`
	}
	if err := json.Unmarshal(schema.JSON, &doc); err != nil {
		t.Fatalf("schema: %v", err)
	}
	const key = "security.assessments.box_min_isolation"
	help := ""
	for _, l := range doc.Leaves {
		if l.Path == key {
			help = l.Help
		}
	}
	if help == "" {
		t.Fatalf("%s has no help in the generated schema", key)
	}
	for _, want := range []string{
		`Default "hw_vm"`,
		"may need a plan or tier",
		"hardware virtual machine boxes",
		"a run ends before any file is copied",
		`"userspace_kernel" or "container"`,
	} {
		if !strings.Contains(help, want) {
			t.Errorf("the help for %s lacks %q: %s", key, want, help)
		}
	}
	for _, banned := range []string{"requires a paid", "needs a paid", "paid plan"} {
		if strings.Contains(strings.ToLower(help), banned) {
			t.Errorf("the help for %s claims a paid plan is needed (%q); the tier rules are the sandbox's: %s", key, banned, help)
		}
	}
}
