package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/marmutapp/superbased-observer/tools/gwbench/fixture"
)

// runFixture: `gwbench fixture list|record|dump DIR|verify`.
func runFixture(args []string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("fixture", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	f, err := fixture.Load()
	if err != nil {
		return err
	}
	switch fs.Arg(0) {
	case "", "list":
		for _, s := range f.Sizes {
			fmt.Fprintf(stdout, "%-6s %7d tokens %8d bytes %6d words sha256 %s\n", s.Name, s.Tokens, s.Bytes, s.Words, s.SHA256)
		}
		return nil
	case "record":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", " ")
		return enc.Encode(f.Record())
	case "dump":
		dir := fs.Arg(1)
		if dir == "" {
			return errors.New("fixture dump: give a directory")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		for _, s := range f.Record() {
			text, _, _ := f.Generate(s.TargetTokens, s.TargetBytes)
			if err := os.WriteFile(filepath.Join(dir, s.Name+".txt"), []byte(text), 0o600); err != nil {
				return err
			}
		}
		return nil
	case "verify":
		for _, s := range f.Sizes {
			if _, err := f.Prompt(s.Name); err != nil {
				return err
			}
		}
		fmt.Fprintln(stdout, "fixture ok:", len(f.Sizes), "sizes")
		return nil
	}
	return fmt.Errorf("fixture: unknown verb %q (list, record, dump, verify)", fs.Arg(0))
}
