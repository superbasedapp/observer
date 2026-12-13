package secassesssvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// box_store.go is the node-local state of the box assessment: the record a run
// carries, the checkpoint of the steps already done (so a daemon that dies
// mid-run still reports what it had), and the writer of the two result files.
// Like the LLM red team's it is node-local files: no migration, no org wire.

// SideBoxRaw is the steps done so far as the box returned them (BoxStepRaw, one
// JSON array, replaced after each step). It holds findings the scan reported and
// bounded evidence; it never holds a file's contents.
const SideBoxRaw = "box-raw.json"

// maxSideBoxRaw is the cap of the checkpoint. A finding is never left out to make
// it fit: the cap is far above any scan of one project (about a hundred thousand
// findings), and a checkpoint that still would not fit is not written and the run
// says so (BoxRecord.CheckpointLost), while the result of a run that finishes is
// built from the steps in memory and never from this file.
const maxSideBoxRaw = 64 << 20

// BoxStepRec is a step's row on the run record: closed words and counts, never a
// finding or a path.
type BoxStepRec struct {
	Step     string `json:"step"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Findings int    `json:"findings,omitempty"`
	// Ignored counts findings the box reported that were not used because a
	// self-test of the step did not come back flagged; Dropped counts the ones
	// refused as malformed or as citing a place the daemon's own copy of the files
	// does not have. Neither is in Findings, and the run row says both.
	Ignored int    `json:"ignored,omitempty"`
	Dropped int    `json:"dropped,omitempty"`
	Engine  string `json:"engine,omitempty"`
	Version string `json:"version,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
	// Exit and HasExit are the exit status of a step that ran the project's code (the
	// tests, the app scan's program), when it ended on its own.
	Exit    int  `json:"exit,omitempty"`
	HasExit bool `json:"has_exit,omitempty"`
	// Model, Comments and Cost are the review step's: the model that wrote it, how many
	// comments the daemon kept and what the call cost (never the comments themselves).
	Model    string                   `json:"model,omitempty"`
	Comments int                      `json:"comments,omitempty"`
	Cost     *secassess.BoxReviewCost `json:"cost,omitempty"`
	// HostHTTP and HostMessage are what the model's host answered when it refused the
	// request: its status and a short, key-free excerpt of its error.
	HostHTTP    int    `json:"host_http,omitempty"`
	HostMessage string `json:"host_message,omitempty"`
	// Files is how many files the step read (0 when it did not say); FilesGiven is
	// how many it was given and Skipped how many it did not read, by closed reason
	// (secassess.BoxSkip*). The run row words a step that read fewer than it was
	// given as "no findings reported in 9 of 12 files".
	Files      int            `json:"files,omitempty"`
	FilesGiven int            `json:"files_given,omitempty"`
	Skipped    map[string]int `json:"skipped,omitempty"`
	// Copied is how many of the project's files were copied into the box for the step (0 when
	// it did not say); the run row words it beside the files the program read.
	Copied int `json:"copied,omitempty"`
}

// BoxRecord is the part of a run the daemon's box job keeps. All fields are
// additive: a run recorded before the box assessment has none.
type BoxRecord struct {
	// Phase is the runner phase (secassess.RunnerPhase): running, ended or
	// interrupted.
	Phase string `json:"phase"`
	// Planned are the steps planned, in order; Done how many have a result;
	// Current the step going now ("" when none).
	Planned []string `json:"planned"`
	Done    int      `json:"done"`
	Current string   `json:"current,omitempty"`
	// Results are the judged steps, written when the job ends.
	Results []BoxStepRec `json:"results,omitempty"`
	// Source is "folder" or "repository" ("" in a record made before repositories were
	// a source: a folder); Repo and Commit name a repository.
	Source string `json:"source,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	// ReviewModel names the model of the review step ("provider:model"; "" when the run
	// has no review) and ShowUSD says the developer's cost display showed dollars when
	// the run was launched: the report's review cost sentence carries a dollar figure
	// only then.
	ReviewModel string `json:"review_model,omitempty"`
	ShowUSD     bool   `json:"show_usd,omitempty"`
	// ExtraHostsOff says the extra hosts were off for this run (the person's choice or
	// the setting): every box reached only its strict list. ExtraHosts are the extra
	// hosts the run's boxes were allowed to reach, written when the job ends.
	ExtraHostsOff bool     `json:"extra_hosts_off,omitempty"`
	ExtraHosts    []string `json:"extra_hosts,omitempty"`
	// Subdir is the folder inside the project the run used as its root ("" is the
	// whole project); the files the steps read, and the places findings cite, are
	// relative to it.
	Subdir string `json:"subdir,omitempty"`
	// Row is the id of the sandbox row the box ran on and Provider its label: the
	// party the project copy was sent to.
	Row      string `json:"row,omitempty"`
	Provider string `json:"provider,omitempty"`
	// Files, Bytes and Excluded describe the upload.
	Files    int   `json:"files,omitempty"`
	Bytes    int64 `json:"bytes,omitempty"`
	Excluded int   `json:"excluded,omitempty"`
	// Posture is what the box was read back as and whether the rule accepted it
	// (the daemon's own reading of the row, never the box's).
	Posture *secassess.BoxPostureRecord `json:"posture,omitempty"`
	// More are the readings of the run, fetch and review boxes (Posture is the scan
	// box's), each with the box it reads.
	More []secassess.BoxPostureRecord `json:"more,omitempty"`
	// Minutes is the box lifetime the run was planned for, after the box-minute
	// limits.
	Minutes int `json:"minutes,omitempty"`
	// Nonce names this run's samples; it is the daemon's own and never leaves the
	// machine. The restart pass needs it to judge what the checkpoint holds.
	Nonce string `json:"nonce,omitempty"`
	// StopWhy is why the job ended: "" finished, "cancelled", "daemon_stopped",
	// "box_failed" or "posture_refused".
	StopWhy string `json:"stop_why,omitempty"`
	// BoxesGone says every box the job made is confirmed deleted; BoxLeftover says a
	// box could not be confirmed deleted and is in the hosted leftover list.
	BoxesGone   bool `json:"boxes_gone,omitempty"`
	BoxLeftover bool `json:"box_leftover,omitempty"`
	// Findings is how many findings the report and findings.sarif hold (every one
	// that counted); Unwritable how many could not be written to the SARIF file.
	Findings   int `json:"findings,omitempty"`
	Unwritable int `json:"unwritable,omitempty"`
	// CheckpointLost says a checkpoint could not be kept in full, so a run cut off
	// before its end may report fewer steps than it finished.
	CheckpointLost bool `json:"checkpoint_lost,omitempty"`
	// Unscanned is the files of a fetched repository the unpack did not write because of
	// their names (nil for a run with none): the assessment is incomplete, and the names
	// (spelled out) are in the report and on the run row. It is written as soon as the
	// tree is unpacked.
	Unscanned *secassess.BoxUnscanned `json:"unscanned,omitempty"`
	// StartedAt and EndedAt bound the job.
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	// Owner is the process whose job runs this record (see RunnerOwner).
	Owner *RunnerOwner `json:"owner,omitempty"`
}

// Running says the job is recorded as going.
func (b *BoxRecord) Running() bool {
	return b != nil && b.Phase == string(secassess.RunnerRunning)
}

// jobOf is whether a run's Observer-run job is recorded as going, and its owner,
// for either kind of job.
func jobOf(r Run) (running bool, owner *RunnerOwner) {
	switch {
	case r.Runner != nil:
		return r.Runner.Running(), r.Runner.Owner
	case r.Box != nil:
		return r.Box.Running(), r.Box.Owner
	}
	return false, nil
}

// capBox bounds the strings and lists of a box record.
func capBox(b *BoxRecord) *BoxRecord {
	if b == nil {
		return nil
	}
	c := *b
	for _, p := range []*string{&c.Phase, &c.Current, &c.Row, &c.Provider, &c.Nonce, &c.StopWhy, &c.Source, &c.Repo, &c.Commit, &c.ReviewModel} {
		*p = clip(*p, maxField)
	}
	if len(c.Planned) > 16 {
		c.Planned = c.Planned[:16]
	}
	c.Planned = append([]string(nil), c.Planned...)
	for i := range c.Planned {
		c.Planned[i] = clip(c.Planned[i], 24)
	}
	if len(c.Results) > 16 {
		c.Results = c.Results[:16]
	}
	c.Results = append([]BoxStepRec(nil), c.Results...)
	for i := range c.Results {
		r := &c.Results[i]
		r.Step, r.Status, r.Reason, r.Engine, r.Version = clip(r.Step, 24), clip(r.Status, 24), clip(r.Reason, 60), clip(r.Engine, 40), clip(r.Version, 40)
		r.Model, r.HostMessage = clip(r.Model, 80), clip(r.HostMessage, 400)
	}
	if p := c.Posture; p != nil {
		q := capPosture(*p)
		c.Posture = &q
	}
	if len(c.More) > 4 {
		c.More = c.More[:4]
	}
	c.More = append([]secassess.BoxPostureRecord(nil), c.More...)
	for i := range c.More {
		c.More[i] = capPosture(c.More[i])
	}
	if len(c.ExtraHosts) > 8 {
		c.ExtraHosts = c.ExtraHosts[:8]
	}
	c.ExtraHosts = append([]string(nil), c.ExtraHosts...)
	for i := range c.ExtraHosts {
		c.ExtraHosts[i] = clip(c.ExtraHosts[i], 120)
	}
	if c.Owner != nil {
		o := *c.Owner
		o.Start = clip(o.Start, maxField)
		c.Owner = &o
	}
	if c.Unscanned.Any() {
		// The count is kept whole; the names are spelled out and at most
		// secassess.BoxUnscannedKeep of them are kept, each of a length a spelled-out
		// name of 256 characters never exceeds.
		u := secassess.NewBoxUnscanned(c.Unscanned.Total, c.Unscanned.Files)
		for i := range u.Files {
			u.Files[i].Name, u.Files[i].Why = clip(u.Files[i].Name, 2200), clip(u.Files[i].Why, 24)
		}
		c.Unscanned = &u
	} else {
		c.Unscanned = nil
	}
	return &c
}

// capPosture bounds the strings and lists of one posture record.
func capPosture(p secassess.BoxPostureRecord) secassess.BoxPostureRecord {
	p.Box, p.Network, p.Isolation, p.Code = clip(p.Box, 12), clip(p.Network, 40), clip(p.Isolation, 40), clip(p.Code, 60)
	p.Reason, p.Described = clip(p.Reason, 400), clip(p.Described, 200)
	if len(p.Hosts) > 32 {
		p.Hosts = p.Hosts[:32]
	}
	p.Hosts = append([]string(nil), p.Hosts...)
	for i := range p.Hosts {
		p.Hosts[i] = clip(p.Hosts[i], 120)
	}
	return p
}

// BoxPhaseOf is the phase of a run for the state derivation: "" for a run that is
// not a box job.
func BoxPhaseOf(r Run) secassess.RunnerPhase {
	if r.Box == nil {
		return ""
	}
	return secassess.RunnerPhase(r.Box.Phase)
}

// ---- the checkpoint ----

// PutBoxRaw replaces a run's checkpoint with the steps done so far. A checkpoint
// over its cap is refused with ErrSideTooLarge and nothing is cut to fit.
func (d *SideData) PutBoxRaw(runID string, raw []secassess.BoxStepRaw) error {
	if d == nil || d.dir == "" {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("secassesssvc.SideData.PutBoxRaw: %w", err)
	}
	return d.Put(runID, SideBoxRaw, data)
}

// ReadBoxRaw reads a run's checkpoint; a missing or unreadable file reads as none
// (the run then reports every step as not run).
func ReadBoxRaw(side *SideData, runID string) []secassess.BoxStepRaw {
	data, ok := side.Get(runID, SideBoxRaw)
	if !ok {
		return nil
	}
	var raw []secassess.BoxStepRaw
	if json.Unmarshal(data, &raw) != nil {
		return nil
	}
	return raw
}

// ---- the result files ----

// WriteBoxFiles writes report.md and, when there is one, findings.sarif into the
// run folder under the project root (PrepareRunDir made it). Both go through
// os.Root with O_CREATE|O_EXCL and mode 0600; a file already there (a second pass
// of the same run) is removed first, because for this kind the files are
// Observer's own. A run with no SARIF removes a stale one.
func WriteBoxFiles(projectRoot, runID string, report, sarif []byte) error {
	p := secassess.ResultPaths(runID)
	if p.Dir == "" || projectRoot == "" {
		return ErrSideRun
	}
	root, err := os.OpenRoot(projectRoot)
	if err != nil {
		return fmt.Errorf("secassesssvc.WriteBoxFiles: %w", err)
	}
	defer func() { _ = root.Close() }()
	if fi, err := root.Stat(p.Dir); err != nil || !fi.IsDir() {
		return fmt.Errorf("secassesssvc.WriteBoxFiles: the run folder is not there: %w", ErrProbeRun)
	}
	write := func(rel string, data []byte) error {
		if err := root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if data == nil {
			return nil
		}
		fh, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, werr := fh.Write(data)
		cerr := fh.Close()
		return errors.Join(werr, cerr)
	}
	if err := errors.Join(write(p.SARIF, sarif), write(p.Report, report)); err != nil {
		return fmt.Errorf("secassesssvc.WriteBoxFiles: %w", err)
	}
	return nil
}

// DeleteBoxFiles removes a box run's result files from its run folder (what
// delete-data does beside deleting the side data).
func DeleteBoxFiles(projectRoot, runID string) error {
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
	for _, rel := range []string{p.Report, p.SARIF} {
		if err := root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("secassesssvc.DeleteBoxFiles: %w", err)
	}
	return nil
}
