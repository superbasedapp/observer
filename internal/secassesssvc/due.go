package secassesssvc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The Due reminder's stored note (security gap closure plan, lane A8). What a
// person chose with "Remind me later" and "Turn off" lives in one small
// node-local JSON file beside the run record, one entry per project. It is
// never on the org wire and needs no migration. The Due STATE itself is not
// stored anywhere: it is computed on every read from the last pen test that counts (secassesssvc.LastPentests)
// and the release tags (secassess.DecideDue); the file holds only these
// choices.

// DueFilename is the note file's name beside the node database.
const DueFilename = "secassess-due.json"

// DueSchema is the file's schema version.
const DueSchema = 1

const (
	dueMaxBytes    = 256 << 10
	dueMaxProjects = 500
	dueHashMax     = 128
)

// ErrDueUnreadable is returned by a write when the note file exists but cannot
// be read: a write from an empty view of it would erase every choice in it.
var ErrDueUnreadable = errors.New("secassesssvc: the Due reminder choices file cannot be read")

// ErrDueAction is returned for an action the table does not have.
var ErrDueAction = errors.New("secassesssvc: unknown Due reminder action")

// ErrDueProject is returned for a project hash that cannot be a key.
var ErrDueProject = errors.New("secassesssvc: a Due reminder needs a project")

type dueFile struct {
	Schema   int                          `json:"schema"`
	Projects map[string]secassess.DueNote `json:"projects"`
}

// DuePath returns the note file beside dbPath ("" when dbPath is empty).
func DuePath(dbPath string) string {
	if dbPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(dbPath), DueFilename)
}

// DueStore serializes this process's reads and writes of one note file.
type DueStore struct {
	path string
	mu   sync.Mutex
}

var (
	dueSharedMu sync.Mutex
	dueShared   = map[string]*DueStore{}
)

// SharedDue returns the one process-wide store for path (an empty path keeps
// nothing: reads are empty and a write is only returned).
func SharedDue(path string) *DueStore {
	if path == "" {
		return &DueStore{}
	}
	dueSharedMu.Lock()
	defer dueSharedMu.Unlock()
	if s, ok := dueShared[path]; ok {
		return s
	}
	s := &DueStore{path: path}
	dueShared[path] = s
	return s
}

func (d *DueStore) read() (dueFile, error) {
	out := dueFile{Schema: DueSchema, Projects: map[string]secassess.DueNote{}}
	if d.path == "" {
		return out, nil
	}
	fh, err := os.Open(d.path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, fmt.Errorf("%w: %w", ErrDueUnreadable, err)
	}
	defer func() { _ = fh.Close() }()
	data, err := io.ReadAll(io.LimitReader(fh, dueMaxBytes+1))
	if err != nil {
		return out, fmt.Errorf("%w: %w", ErrDueUnreadable, err)
	}
	if len(data) > dueMaxBytes {
		return out, fmt.Errorf("%w: over %d bytes", ErrDueUnreadable, dueMaxBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return out, nil
	}
	var f dueFile
	if err := json.Unmarshal(data, &f); err != nil {
		return out, fmt.Errorf("%w: %w", ErrDueUnreadable, err)
	}
	if f.Schema != DueSchema {
		return out, fmt.Errorf("%w: schema %d", ErrDueUnreadable, f.Schema)
	}
	if f.Projects == nil {
		f.Projects = map[string]secassess.DueNote{}
	}
	return f, nil
}

// All returns every stored note, keyed by project root hash. An unreadable file
// returns no notes and the error, so a caller can say the choices could not be
// read instead of showing every reminder as if nothing was chosen.
func (d *DueStore) All() (map[string]secassess.DueNote, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f, err := d.read()
	return f.Projects, err
}

// Get returns one project's note (zero when it has none).
func (d *DueStore) Get(project string) (secassess.DueNote, error) {
	all, err := d.All()
	return all[project], err
}

// Apply runs the action on the project's note (secassess.ApplyDueAction), writes
// the file atomically and returns the new note. A note that comes out empty is
// removed, so the file holds only live choices; an expired snooze is also
// dropped on the way. now is the caller's clock.
func (d *DueStore) Apply(project, action string, now time.Time) (secassess.DueNote, error) {
	if project == "" || len(project) > dueHashMax {
		return secassess.DueNote{}, ErrDueProject
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	f, err := d.read()
	if err != nil {
		return secassess.DueNote{}, err
	}
	next, ok := secassess.ApplyDueAction(f.Projects[project], action, now)
	if !ok {
		return secassess.DueNote{}, ErrDueAction
	}
	if next.Empty() {
		delete(f.Projects, project)
	} else {
		f.Projects[project] = next
	}
	for k, n := range f.Projects {
		if k != project && !n.Off && !n.RemindUntil.After(now) {
			delete(f.Projects, k)
		}
	}
	if len(f.Projects) > dueMaxProjects {
		return secassess.DueNote{}, fmt.Errorf("secassesssvc.DueStore.Apply: more than %d projects hold a choice", dueMaxProjects)
	}
	if d.path == "" {
		return next, nil
	}
	f.Schema = DueSchema
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return secassess.DueNote{}, fmt.Errorf("secassesssvc.DueStore.Apply: marshal: %w", err)
	}
	if err := writeFileAtomic(d.path, append(data, '\n'), ".secassess-due-*.tmp"); err != nil {
		return secassess.DueNote{}, err
	}
	return next, nil
}

// IsPentestForDue reports whether the run is a pen test the Due reminder
// looks at: a started local pen test that is not a retest. A run that was held,
// claimed or cancelled never started; a retest replays findings an earlier run
// made to see whether they still hold, so it checks old findings and is not a
// new pen test of the project.
func IsPentestForDue(r Run) bool {
	return r.Kind == string(secassess.PentestLocal) && r.IsStarted() && r.RetestOf == ""
}

// usableResultRules is the ordered table of what makes a run's result usable:
// the first row that holds says yes. A run stopped early, one still running,
// one whose result was never checked and one whose result was refused (the
// validation said invalid) match no row.
var usableResultRules = []func(r Run) bool{
	// The model contracts: the result was checked and kept, whole or in part.
	func(r Run) bool {
		if r.Validation == nil {
			return false
		}
		st := secassess.ValidationState(r.Validation.State)
		return st == secassess.ValidationValid || st == secassess.ValidationPartial
	},
	// A record from before the model contracts: the findings were imported, or
	// the import found nothing to import.
	func(r Run) bool {
		if r.Import == nil {
			return false
		}
		o := secassess.ImportOutcome(r.Import.Outcome)
		return o == secassess.ImportDone || o == secassess.ImportNoFindings
	},
}

// RunHasUsableResult reports whether the run finished with a result that was
// checked and kept (see usableResultRules). The Due reminder counts only such
// a run as "the last pen test".
func RunHasUsableResult(r Run) bool {
	for _, rule := range usableResultRules {
		if rule(r) {
			return true
		}
	}
	return false
}

// PentestLast is a project's pen test history as the Due reminder reads it.
type PentestLast struct {
	// Run, At and Has: the last pen test that counts, when it started. Has is
	// false when none counts.
	Run Run
	At  time.Time
	Has bool
	// Newer, NewerAt and HasNewer: the newest pen test, when it started after the
	// counted one (or when none counts) and has no usable result. The reminder
	// says so, with the date of the counted one.
	Newer    Run
	NewerAt  time.Time
	HasNewer bool
}

// PlanRun is the run whose plan "Prepare the same plan" repeats: the one that
// counts, else the newest pen test that did not, so the form opens filled in
// either way.
func (p PentestLast) PlanRun() (Run, bool) {
	switch {
	case p.Has:
		return p.Run, true
	case p.HasNewer:
		return p.Newer, true
	}
	return Run{}, false
}

// LastPentests returns the project's last pen test that counts (a started local
// pen test, not a retest, whose result was checked and kept) by its start time
// (ConfirmedAt when it was confirmed, else CreatedAt, the run row's own
// convention), and the newest pen test when that one has no usable result.
func LastPentests(runs []Run, projectRootHash string) PentestLast {
	var out PentestLast
	var newest Run
	var newestAt time.Time
	haveNewest := false
	for _, r := range runs {
		if r.ProjectRootHash != projectRootHash || !IsPentestForDue(r) {
			continue
		}
		at := RunStart(r)
		if !haveNewest || at.After(newestAt) {
			newest, newestAt, haveNewest = r, at, true
		}
		if RunHasUsableResult(r) && (!out.Has || at.After(out.At)) {
			out.Run, out.At, out.Has = r, at, true
		}
	}
	if haveNewest && (!out.Has || newestAt.After(out.At)) {
		out.Newer, out.NewerAt, out.HasNewer = newest, newestAt, true
	}
	return out
}

// RunStart is when the run started: ConfirmedAt, else CreatedAt.
func RunStart(r Run) time.Time {
	if !r.ConfirmedAt.IsZero() {
		return r.ConfirmedAt.UTC()
	}
	return r.CreatedAt.UTC()
}

// ProjectsWithPentest returns the project hashes that have a started local pen
// test run that is not a retest, whatever became of its result, in a fixed
// order (a project whose only pen tests have no usable result is listed, and
// says so).
func ProjectsWithPentest(runs []Run) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range runs {
		if !IsPentestForDue(r) || r.ProjectRootHash == "" || seen[r.ProjectRootHash] {
			continue
		}
		seen[r.ProjectRootHash] = true
		out = append(out, r.ProjectRootHash)
	}
	sort.Strings(out)
	return out
}
