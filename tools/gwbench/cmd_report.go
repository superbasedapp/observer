package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/tools/gwbench/report"
)

// runReport: `gwbench report -in DIR [-in DIR2] -baseline direct -out DIR`.
// It walks every rep*.json that load wrote, groups by cell and target, and
// writes results.json and summary.md. Budget, chaos and guard result files
// (budget-*.json, chaos-*.json, guard-*.json) found under -in are folded in.
func runReport(args []string, stdout, _ io.Writer) error {
	fset := flag.NewFlagSet("report", flag.ContinueOnError)
	var ins stringsFlag
	fset.Var(&ins, "in", "a load output directory (repeatable)")
	baseline := fset.String("baseline", "direct", "the direct-baseline target name")
	out := fset.String("out", ".", "where to write results.json and summary.md")
	title := fset.String("title", "gwbench results", "summary title")
	notes := fset.String("notes", "", "a JSON file mapping target name to its effective profile and durability note")
	extra := fset.String("extra", "", "a Markdown file appended after the host section")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if len(ins) == 0 {
		return errors.New("report: give -in")
	}
	cells := map[string]map[string][]report.Repeat{}
	doc := report.Doc{Title: *title, Notes: map[string]string{}}
	for _, in := range ins {
		if err := walkReportInput(in, cells, &doc); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(cells))
	for n := range cells {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		doc.Cells = append(doc.Cells, report.Compute(n, cells[n], *baseline))
	}
	if *notes != "" {
		b, err := os.ReadFile(*notes)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &doc.Notes); err != nil {
			return fmt.Errorf("notes: %w", err)
		}
	}
	if *extra != "" {
		b, err := os.ReadFile(*extra)
		if err != nil {
			return err
		}
		doc.Extra = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	}
	return writeReport(*out, doc, stdout)
}

// writeReport writes results.json and summary.md into out and prints the
// one-line summary.
func writeReport(out string, doc report.Doc, stdout io.Writer) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(out, "results.json"), doc); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(out, "summary.md"))
	if err != nil {
		return err
	}
	report.WriteMarkdown(f, doc)
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "report: %d cells -> %s\n", len(doc.Cells), out)
	return nil
}

// walkReportInput folds every report file under in (a directory, or one
// file) into cells and doc. The walk and every read go through an os.Root
// opened on in (on its parent when in names a file), so a symlink found
// during the walk cannot steer a read outside it.
func walkReportInput(in string, cells map[string]map[string][]report.Repeat, doc *report.Doc) error {
	dir, start := in, "."
	fi, err := os.Lstat(in)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		dir, start = filepath.Dir(in), filepath.Base(in)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	fsys := root.FS()
	return fs.WalkDir(fsys, start, func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		return foldReportFile(fsys, rel, filepath.Join(dir, filepath.FromSlash(rel)), cells, doc)
	})
}

// foldReportFile folds one walked file into cells and doc: a load repeat
// (rep*.json) into its cell and target, a budget/chaos/guard result file
// into the matching doc section. Other files are ignored. rel is the file's
// slash path inside fsys; name is how errors name it.
func foldReportFile(fsys fs.FS, rel, name string, cells map[string]map[string][]report.Repeat, doc *report.Doc) error {
	base := filepath.Base(name)
	switch {
	case strings.HasPrefix(base, "rep") && strings.HasSuffix(base, ".json"):
		var r report.Repeat
		var host struct {
			Host map[string]any `json:"host"`
		}
		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if r.Result == nil {
			return nil
		}
		_ = json.Unmarshal(b, &host)
		if doc.Host == nil {
			doc.Host = host.Host
		}
		cn, tn := r.Result.Cell.Name, r.Result.Target.Name
		if cells[cn] == nil {
			cells[cn] = map[string][]report.Repeat{}
		}
		cells[cn][tn] = append(cells[cn][tn], r)
	case strings.HasSuffix(base, ".json") && (strings.HasPrefix(base, "budget-") || strings.HasPrefix(base, "chaos-") || strings.HasPrefix(base, "guard-")):
		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		var nj report.NamedJSON
		if err := json.Unmarshal(b, &nj); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		switch {
		case strings.HasPrefix(base, "budget-"):
			doc.Budget = append(doc.Budget, nj)
		case strings.HasPrefix(base, "chaos-"):
			doc.Chaos = append(doc.Chaos, nj)
		default:
			doc.Guard = append(doc.Guard, nj)
		}
	}
	return nil
}
