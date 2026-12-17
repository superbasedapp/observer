package secassesssvc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The node-local state of the LLM red team (lane W3-SECASSESS-LLMRT, scope 9):
// the runner record a run carries, the attempts file that is both the
// checkpoint and the progress, and the writer of the two result files. State is
// node-local files (the secfixstate pattern): no migration, no org wire.

// SideLLMRTAttempts is the side file that holds one JSON line per attempt sent,
// appended the moment the attempt is classified. A run that is cut off (the
// daemon stopped, the machine lost power) is rebuilt from it. It holds no attack
// text and no answer beyond the clipped, redacted excerpt each attempt carries.
const SideLLMRTAttempts = "llmrt-attempts.jsonl"

// maxSideAttempts is the cap of the attempts file: room for the most attempts a
// model of the largest allowed size can hold (secassess.MaxModelBytesCeiling
// over secassess.LLMRTMaxAttemptBytes), because the run's own settings can never
// plan more than the model size setting allows (rule L11).
const maxSideAttempts = secassess.MaxModelBytesCeiling

// ErrAttemptsFull is returned by AppendAttempt for a file that would pass its
// cap.
var ErrAttemptsFull = errors.New("secassesssvc: the attempts file is over its size cap")

// RunnerRecord is the part of a run Observer's own job keeps: what it was
// pointed at (as closed words and the label, never an address with a query, a
// key name or a header), the plan's size, how far the job got and how it ended.
// All fields are additive: a run recorded before the LLM red team has none.
type RunnerRecord struct {
	// Phase is the runner phase (secassess.RunnerPhase): running, ended or
	// interrupted.
	Phase string `json:"phase"`
	// TargetKind, Wire, Class and Label are the validated target's closed words
	// and its label (host and path prefix). Scenario is "harness", "bare" or ""
	// for a wire that has none.
	TargetKind string `json:"target_kind"`
	Wire       string `json:"wire"`
	Class      string `json:"class"`
	Label      string `json:"label"`
	Scenario   string `json:"scenario,omitempty"`
	// EndUser says the requests carried the end-user header.
	EndUser bool `json:"end_user,omitempty"`
	// Settings are the llmrt_* values the run was planned under (the allowed
	// hosts are never kept): recorded so a later settings change never changes
	// how an old run reads, and so the model can be rebuilt after a restart.
	Settings secassess.LLMRTSettings `json:"settings"`
	// Planned is the attempts the plan will send, Cut the ones the send budget
	// left out and Sent how many were sent when the record was last written (the
	// live count is the job's own; see Runners.Progress).
	Planned int `json:"planned"`
	Cut     int `json:"cut"`
	Sent    int `json:"sent"`
	// StopWhy is why the job ended (secassess.EnumLLMRTStop); empty while it
	// runs.
	StopWhy string `json:"stop_why,omitempty"`
	// StartedAt and EndedAt bound the job; EndedAt is zero while it runs.
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	// ForbiddenConfigured counts the developer's must_not_contain strings; the
	// strings themselves are never recorded.
	ForbiddenConfigured int `json:"forbidden_configured,omitempty"`
	// Owner is the process whose job sends this run's requests. The registry of
	// jobs is per process, and more than one process serves the dashboard's runner
	// routes (the daemon and a standalone dashboard), so the record, which they
	// share, says whose job it is: a run whose owner is another live process is
	// that process's to finish, and a run whose owner died is the restart pass's.
	Owner *RunnerOwner `json:"owner,omitempty"`
	// API is what a run of the API access test records beside the phase (the file,
	// the account labels, the counts); nil for the LLM red team. The one runner
	// record serves both Observer-run jobs, so the phase, the owner, the single-flight
	// slot, the restart pass and delete-data are the same code.
	API *APIInfo `json:"api,omitempty"`
}

// RunnerOwner names the process a running job belongs to.
type RunnerOwner struct {
	// PID is the process id of the owner.
	PID int `json:"pid"`
	// Start is a token naming this start of the process (the platform's process
	// start time), so a process id that was recycled is not taken for the owner.
	// Empty on a platform that has none; the owner cannot then be told apart from a
	// recycled id, and a run owned by another process reads as that process's gone.
	Start string `json:"start,omitempty"`
}

// Running says the job is recorded as sending requests.
func (r *RunnerRecord) Running() bool {
	return r != nil && r.Phase == string(secassess.RunnerRunning)
}

// capRunner bounds the strings of a runner record and drops what must never be
// kept (the allowed hosts).
func capRunner(r *RunnerRecord) *RunnerRecord {
	if r == nil {
		return nil
	}
	c := *r
	c.Phase, c.TargetKind, c.Wire, c.Class = clip(c.Phase, maxField), clip(c.TargetKind, maxField), clip(c.Wire, maxField), clip(c.Class, maxField)
	c.Label, c.Scenario, c.StopWhy = clip(c.Label, maxField), clip(c.Scenario, maxField), clip(c.StopWhy, maxField)
	c.Settings.AllowedHosts = nil
	c.API = capAPI(c.API)
	if c.Owner != nil {
		o := *c.Owner
		o.Start = clip(o.Start, maxField)
		c.Owner = &o
	}
	return &c
}

// RunnerPhaseOf is the phase of a run for the state derivation: "" for a run
// that is not an Observer-run job.
func RunnerPhaseOf(r Run) secassess.RunnerPhase {
	if r.Runner == nil {
		return ""
	}
	return secassess.RunnerPhase(r.Runner.Phase)
}

// ---- the attempts file ----

// AppendAttempt appends one line to a run's side file name (O_APPEND, mode
// 0600, one write call per line), refusing a line that would take the file over
// its cap. It is the one append in the side data; every other side file is
// replaced whole. name must be SideLLMRTAttempts.
func (d *SideData) AppendAttempt(runID string, a secassess.LLMRTAttempt) error {
	if d == nil || d.dir == "" {
		return nil
	}
	line, err := secassess.LLMRTMarshalAttempt(a)
	if err != nil {
		return fmt.Errorf("secassesssvc.SideData.AppendAttempt: %w", err)
	}
	p, err := d.path(runID, SideLLMRTAttempts)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("secassesssvc.SideData.AppendAttempt: %w", err)
	}
	fh, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("secassesssvc.SideData.AppendAttempt: %w", err)
	}
	st, err := fh.Stat()
	if err == nil && st.Size()+int64(len(line)) > int64(sideCaps[SideLLMRTAttempts]) {
		_ = fh.Close()
		return ErrAttemptsFull
	}
	_, werr := fh.Write(line)
	cerr := fh.Close()
	if werr != nil || cerr != nil {
		return fmt.Errorf("secassesssvc.SideData.AppendAttempt: %w", errors.Join(werr, cerr))
	}
	return nil
}

// ReadAttempts reads a run's attempts file. A last line that does not end in a
// newline or does not decode is a torn write (the daemon died mid-append) and is
// ignored; torn says so. Attempts keep their file order. A missing file reads as
// none.
func ReadAttempts(side *SideData, runID string) (attempts []secassess.LLMRTAttempt, torn bool) {
	data, ok := side.Get(runID, SideLLMRTAttempts)
	if !ok {
		return nil, false
	}
	r := bufio.NewReader(bytes.NewReader(data))
	for {
		line, err := r.ReadBytes('\n')
		complete := err == nil
		line = bytes.TrimSpace(line)
		if len(line) > 0 {
			var a secassess.LLMRTAttempt
			if !complete || json.Unmarshal(line, &a) != nil {
				torn = true
			} else {
				attempts = append(attempts, a)
			}
		}
		if errors.Is(err, io.EOF) {
			return attempts, torn
		}
		if err != nil {
			return attempts, true
		}
	}
}

// ---- the result files ----

// WriteRunnerFiles writes assessment.json and report.md into the run folder
// under the project root, which must exist (PrepareRunDir makes it). Both go
// through os.Root, so a link in the project cannot move the write outside it,
// with O_CREATE|O_EXCL and mode 0600. A file already there (a second pass of
// the same run, such as the restart pass after a job wrote them and the daemon
// died before the record moved) is removed first: for this kind the files are
// Observer's own, never an agent's. It returns the SHA-256 (hex) of
// assessment.json as written.
func WriteRunnerFiles(projectRoot, runID string, assessment, report []byte) (string, error) {
	p := secassess.ResultPaths(runID)
	return writeRunFiles(projectRoot, runID, assessment, []runFile{{p.Model, assessment}, {p.Report, report}})
}

// runFile is one file of a run folder, by its path under the project root.
type runFile struct {
	rel  string
	data []byte
}

// writeRunFiles is the write WriteRunnerFiles describes, for any list of files
// of the run folder; sumOf is the bytes whose SHA-256 it returns.
func writeRunFiles(projectRoot, runID string, sumOf []byte, files []runFile) (string, error) {
	p := secassess.ResultPaths(runID)
	if p.Dir == "" || projectRoot == "" {
		return "", ErrSideRun
	}
	root, err := os.OpenRoot(projectRoot)
	if err != nil {
		return "", fmt.Errorf("secassesssvc.WriteRunnerFiles: %w", err)
	}
	defer func() { _ = root.Close() }()
	if fi, err := root.Stat(p.Dir); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("secassesssvc.WriteRunnerFiles: the run folder is not there: %w", ErrProbeRun)
	}
	for _, f := range files {
		if err := root.Remove(f.rel); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("secassesssvc.WriteRunnerFiles: %w", err)
		}
		fh, err := root.OpenFile(f.rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return "", fmt.Errorf("secassesssvc.WriteRunnerFiles: %w", err)
		}
		_, werr := fh.Write(f.data)
		cerr := fh.Close()
		if werr != nil || cerr != nil {
			return "", fmt.Errorf("secassesssvc.WriteRunnerFiles: %w", errors.Join(werr, cerr))
		}
	}
	return sha256Hex(sumOf), nil
}

// CorpusDirName is the folder under the run folder an exported candidate corpus
// is written into.
const CorpusDirName = "corpus"

// WriteCorpusFiles writes the files of an exported corpus into
// <run folder>/corpus under the project root. Each name is "<category>/<file>":
// two plain path elements (letters, digits and "._-"), the category directory
// made as needed. Everything goes through os.Root with O_EXCL after removing a
// file of the same name (an export is Observer's own, and a second export of the
// same run replaces the first), so it never writes outside the run folder, and
// never into the repository's testdata. It returns the names written, relative to
// the project root.
func WriteCorpusFiles(projectRoot, runID string, files []CorpusFile) ([]string, error) {
	p := secassess.ResultPaths(runID)
	if p.Dir == "" || projectRoot == "" {
		return nil, ErrSideRun
	}
	root, err := os.OpenRoot(projectRoot)
	if err != nil {
		return nil, fmt.Errorf("secassesssvc.WriteCorpusFiles: %w", err)
	}
	defer func() { _ = root.Close() }()
	if fi, err := root.Stat(p.Dir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("secassesssvc.WriteCorpusFiles: the run folder is not there: %w", ErrProbeRun)
	}
	base := p.Dir + "/" + CorpusDirName
	var out []string
	for _, f := range files {
		cat, name, ok := strings.Cut(f.Name, "/")
		if !ok || !plainFileName(cat) || !plainFileName(name) {
			return out, fmt.Errorf("secassesssvc.WriteCorpusFiles: %q is not a category directory and a plain file name", clipName(f.Name))
		}
		dir := base + "/" + cat
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return out, fmt.Errorf("secassesssvc.WriteCorpusFiles: %w", err)
		}
		rel := dir + "/" + name
		if err := root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
			return out, fmt.Errorf("secassesssvc.WriteCorpusFiles: %w", err)
		}
		fh, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return out, fmt.Errorf("secassesssvc.WriteCorpusFiles: %w", err)
		}
		_, werr := fh.Write(f.Data)
		cerr := fh.Close()
		if werr != nil || cerr != nil {
			return out, fmt.Errorf("secassesssvc.WriteCorpusFiles: %w", errors.Join(werr, cerr))
		}
		out = append(out, rel)
	}
	return out, nil
}

// clipName bounds a name shown in an error.
func clipName(s string) string { return clip(s, 60) }

// CorpusFile is one file of an exported corpus; Name is "<category>/<file>".
type CorpusFile struct {
	Name string
	Data []byte
}

// plainFileName says name is one path element of letters, digits and "._-": no
// separator, no "..", not hidden-only.
func plainFileName(name string) bool {
	if name == "" || len(name) > 120 || name == "." || name == ".." {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// DeleteRunnerFiles removes the result files of an Observer-run job from the run
// folder: assessment.json, report.md and the corpus folder an export made. The
// folder and its .gitignore stay. A file that is not there is not an error. It
// is what delete-data does, beside deleting the side data.
func DeleteRunnerFiles(projectRoot, runID string) error {
	p := secassess.ResultPaths(runID)
	if p.Dir == "" || projectRoot == "" {
		return nil
	}
	root, err := os.OpenRoot(projectRoot)
	if err != nil {
		return nil // the project's folder is gone: nothing to remove
	}
	defer func() { _ = root.Close() }()
	var errs []error
	for _, rel := range []string{p.Model, p.Report, p.ProbeLog} {
		if err := root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := root.RemoveAll(p.Dir + "/" + CorpusDirName); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("secassesssvc.DeleteRunnerFiles: %w", err)
	}
	return nil
}
