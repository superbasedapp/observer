package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/components"
	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestThisMachineCommandsAreRealVerbs checks the commands the online
// dashboard's This machine page tells a developer to type (headless plan
// O1; web2/src/lib/thisMachine.json) against the real observer command
// tree: every verb exists and runs, takes the arguments given (a <name> is
// a placeholder the developer fills in), every --flag is one the verb
// takes, and every `config set <key> <value>` passes the same checks the
// verb runs. web2 is private-only, so the public tree skips.
//
// A row whose command an edition can leave out names its node component
// (component): the page then says the command is not in every edition and
// how to check the machine's build. Such a row is checked in every build
// that offers the component and skipped in one that does not; its id must
// be a node catalog id. A row with no component must run in every build.
func TestThisMachineCommandsAreRealVerbs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "web2", "src", "lib", "thisMachine.json"))
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("web2 is not in this tree")
	}
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rows []struct {
			ID        string `json:"id"`
			Command   string `json:"command"`
			Component string `json:"component"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	root := newRootCmd()
	checked := 0
	for _, r := range doc.Rows {
		if r.Component != "" {
			if c, ok := components.Get(r.Component); !ok || c.Binary != components.BinaryNode {
				t.Errorf("%s: component %q is not a node catalog id", r.ID, r.Component)
				continue
			}
			if r.Command == "" {
				t.Errorf("%s: a component names the edition a command needs; this row has no command", r.ID)
				continue
			}
			if !buildOffers(r.Component) {
				continue // the page tells a machine without it so
			}
		}
		if r.Command == "" {
			continue
		}
		checked++
		fields := strings.Fields(r.Command)
		if fields[0] != "observer" {
			t.Errorf("%s: %q does not start with observer", r.ID, r.Command)
			continue
		}
		cmd, rest := root, fields[1:]
		var args []string
		for i, f := range rest {
			if strings.HasPrefix(f, "-") || strings.HasPrefix(f, "<") {
				args = rest[i:]
				break
			}
			next := dashChild(cmd, f)
			if next == nil {
				args = rest[i:]
				break
			}
			cmd = next
		}
		if cmd == root {
			t.Errorf("%s: %q names no observer verb", r.ID, r.Command)
			continue
		}
		var positional []string
		yes := false
		for _, a := range args {
			if !strings.HasPrefix(a, "--") {
				positional = append(positional, a)
				continue
			}
			name := strings.TrimPrefix(a, "--")
			if i := strings.IndexByte(name, '='); i >= 0 {
				name = name[:i]
			}
			if cmd.Flags().Lookup(name) == nil && cmd.InheritedFlags().Lookup(name) == nil {
				t.Errorf("%s: %s takes no --%s", r.ID, cmd.CommandPath(), name)
			}
			if name == "yes" {
				yes = true
			}
		}
		if !cmd.Runnable() {
			t.Errorf("%s: %s is a group, not a verb: %q", r.ID, cmd.CommandPath(), r.Command)
			continue
		}
		for _, a := range positional {
			if cmd.HasSubCommands() && !strings.HasPrefix(a, "<") {
				t.Errorf("%s: %s has no subcommand %q", r.ID, cmd.CommandPath(), a)
			}
		}
		if cmd.Args != nil {
			if err := cmd.Args(cmd, positional); err != nil {
				t.Errorf("%s: %q: %v", r.ID, r.Command, err)
			}
		}
		if cmd.CommandPath() == "observer config set" {
			if len(positional) != 2 {
				t.Errorf("%s: config set needs a key and a value: %q", r.ID, r.Command)
				continue
			}
			if _, err := planConfigSet(config.Default(), positional[0], positional[1], nil, yes); err != nil {
				t.Errorf("%s: %q is refused: %v", r.ID, r.Command, err)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no commands found in thisMachine.json")
	}
}
