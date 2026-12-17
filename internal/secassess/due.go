package secassess

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// The "Due" reminder for repeat pen tests (security gap closure plan, lane A8,
// beta). A project is Due when a release tag newer than its last pen test is
// reachable from HEAD, or when its last pen test is older than a set number of
// days. The state is computed on every read from the run record and the tags,
// never stored: this file is the pure side, the facts a decision reads, the
// ordered table of rules, the reading of `git for-each-ref` and the small
// table of what "Remind me later" and "Turn off" do to the one stored note
// (a snooze date and an off flag per project). Nothing here reads the disk,
// the clock or git; the dashboard runs git through the read-only seam and
// passes the answer in.
//
// Nothing in the state starts a run. The reminder only says "Due" and points at
// a plan; a person presses Start, as for every other assessment.

// The states of a verdict.
const (
	// DueStateDue is shown as the chip.
	DueStateDue = "due"
	// DueStateNotDue shows nothing (a quiet note at most).
	DueStateNotDue = "not_due"
	// DueStateUnchecked says the release check could not run. It is never
	// "not due": what was not checked is not clean.
	DueStateUnchecked = "unchecked"
	// DueStateReminded is a Due project hidden by "Remind me later".
	DueStateReminded = "reminded"
	// DueStateOff is a Due project hidden by "Turn off" for the project.
	DueStateOff = "off"
	// DueStateDisabled says no rule can make a project Due with these settings.
	DueStateDisabled = "disabled"
)

// The reason codes of a verdict. The first three are the Due reasons, the rest
// say why a project is not shown as Due; every code the screens can show has a
// row in the web table of fixes (DueReasonCodes lists them).
const (
	DueRelease        = "due_release"
	DueDays           = "due_days"
	DueNoRun          = "due_no_run"
	DueNoRunYet       = "no_run"
	DueNoTags         = "no_tags"
	DueUpToDate       = "up_to_date"
	DueSettingsOff    = "settings_off"
	DueRemindedLater  = "reminded_later"
	DueTurnedOff      = "turned_off"
	DueGitUnavailable = "git_unavailable"
	DueGitRefused     = "git_refused"
	DueNotARepo       = "not_a_repo"
	DueGitFailed      = "git_failed"
	// DueTagsUnread says git listed tags and some line of its answer could not
	// be read, so a newer release may exist that was not counted.
	DueTagsUnread = "tags_unread"
	DueFolderGone = "folder_gone"
	// DueRunsUnreadable says the run history could not be read, so nobody can
	// tell when the last pen test ran. DueNoteUnreadable says the file with
	// the Remind me later and Turn off choices could not be read.
	DueRunsUnreadable = "runs_unreadable"
	DueNoteUnreadable = "note_unreadable"
)

// DueDefaultDays is the default of due_after_days.
const DueDefaultDays = 30

// DueRemindDays is how long "Remind me later" hides the reminder.
const DueRemindDays = 7

// dueTagNameMax bounds a tag name that is shown or stored.
const dueTagNameMax = 100

// DueReasonCodes returns the codes a screen can show beside the chip: the
// reasons a project that would be Due is hidden, and the reasons the release
// check could not run. The dashboard's coverage test reads it so a code added
// here without a web row fails the build.
func DueReasonCodes() []string {
	return []string{
		DueSettingsOff, DueNoTags, DueRemindedLater, DueTurnedOff,
		DueGitUnavailable, DueGitRefused, DueNotARepo, DueGitFailed, DueTagsUnread, DueFolderGone,
		DueRunsUnreadable, DueNoteUnreadable,
	}
}

// DueSettings are the three [security.assessments] settings the rules read.
type DueSettings struct {
	// AfterRelease is due_after_release: a newer release makes a project Due.
	AfterRelease bool
	// AfterDays is due_after_days: a last pen test older than this many days
	// makes a project Due. Zero or less switches the days rule off.
	AfterDays int
	// WithoutRun is due_without_run: a project with no pen test is Due as
	// "no pen test yet". Off by default.
	WithoutRun bool
}

// DueTag is one release tag reachable from HEAD.
type DueTag struct {
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// DueReleaseFacts is what the release check read. Read is false when git could not
// be read; Code then says why (one of the git reason codes, DueGitFailed when
// it is empty).
type DueReleaseFacts struct {
	Read bool
	Code string
	Tags []DueTag
	// Skipped is how many lines of git's answer could not be read (ParseDueTags).
	// A read answer with some skipped is a release half that was not fully
	// checked: a tag that was not counted may be the newer one.
	Skipped int
}

// DueFacts is everything the decision reads.
type DueFacts struct {
	// Now is the caller's clock.
	Now      time.Time
	Settings DueSettings
	// RunsUnreadable says the run history could not be read: the project then
	// has no known last run, and that is not "no pen test yet".
	RunsUnreadable bool
	// HasRun says the project has a pen test that counts (started, not a retest,
	// with a result that was checked and kept); LastStart is when the last one
	// started and RunID its id.
	HasRun    bool
	RunID     string
	LastStart time.Time
	// NewerStart is when the newest pen test started, when that one has no usable
	// result (stopped early, still running, not checked or refused) and started
	// after the one that counts, or when none counts. Zero: there is no such run.
	// The verdict then says so, with the date of the one that counts.
	NewerStart time.Time
	// Release is the release check, read only when the release rule is on and
	// the project has a run.
	Release DueReleaseFacts
	// RemindUntil and TurnedOff are the project's stored note.
	RemindUntil time.Time
	TurnedOff   bool
}

// DueVerdict is the answer.
type DueVerdict struct {
	// State is one of the DueState constants.
	State string `json:"state"`
	// Code is the reason code behind the state.
	Code string `json:"code"`
	// Why is the chip's reason, "a newer release v1.1.0 exists" or "last pen
	// test 41 days ago". Set for a Due project, and kept on a hidden one so the
	// note beside it can say what it is hiding.
	Why string `json:"why,omitempty"`
	// Words is the sentence for the code.
	Words string `json:"words"`
	// Tag is the newest release tag newer than the last pen test.
	Tag string `json:"tag,omitempty"`
	// Days is the days since the last pen test (0 when there is none).
	Days int `json:"days"`
	// HiddenCode is, for a reminded or off project, the Due code it hides.
	HiddenCode string `json:"hidden_code,omitempty"`
	// ReleaseCheck and ReleaseWords say the release rule is on but could not
	// be read although the project is Due by days: the days answer stands, and
	// this says the other half was not checked.
	ReleaseCheck string `json:"release_check,omitempty"`
	ReleaseWords string `json:"release_words,omitempty"`
}

// DueDaysSince is whole days from last to now, 0 when last is not before now.
func DueDaysSince(now, last time.Time) int {
	if !now.After(last) {
		return 0
	}
	return int(now.Sub(last) / (24 * time.Hour))
}

// dueCalc is the decision's working set: the facts and what the rules read off
// them once.
type dueCalc struct {
	f       DueFacts
	days    int
	newest  DueTag
	hasNew  bool
	release bool // the release rule is on and the project has a run
}

// dueRule is one row: the first row whose test holds decides.
type dueRule struct {
	code  string
	state string
	test  func(c *dueCalc) bool
	why   func(c *dueCalc) string
	words func(c *dueCalc) string
}

// dueRules is the ordered table. One test case per row (due_test.go).
var dueRules = []dueRule{
	{
		code: DueSettingsOff, state: DueStateDisabled,
		test: func(c *dueCalc) bool {
			s := c.f.Settings
			return !s.AfterRelease && s.AfterDays <= 0 && (c.f.HasRun || !s.WithoutRun)
		},
		words: func(c *dueCalc) string {
			return "The Due reminder is off in Settings: the release rule and the days rule are both off, so a project with a pen test is never shown as Due."
		},
	},
	{
		code: DueRunsUnreadable, state: DueStateUnchecked,
		test: func(c *dueCalc) bool { return c.f.RunsUnreadable },
		words: func(c *dueCalc) string {
			return "The run history file cannot be read, so Observer cannot tell when the last pen test ran. Nothing is shown as up to date until it can."
		},
	},
	{
		code: DueNoRun, state: DueStateDue,
		test: func(c *dueCalc) bool { return !c.f.HasRun && c.f.Settings.WithoutRun },
		why:  func(c *dueCalc) string { return "no pen test yet" },
		words: func(c *dueCalc) string {
			if !c.f.NewerStart.IsZero() {
				return "No pen test with a kept result exists for this project yet."
			}
			return "No pen test has been run on this project yet."
		},
	},
	{
		code: DueNoRunYet, state: DueStateNotDue,
		test: func(c *dueCalc) bool { return !c.f.HasRun },
		words: func(c *dueCalc) string {
			if !c.f.NewerStart.IsZero() {
				return "No pen test with a kept result exists for this project yet, so there is nothing to count from. A project without one is shown as Due only when that is turned on in Settings."
			}
			return "No pen test has been run on this project yet, so there is nothing to repeat. A project without one is shown as Due only when that is turned on in Settings."
		},
	},
	{
		code: DueRelease, state: DueStateDue,
		test: func(c *dueCalc) bool { return c.release && c.f.Release.Read && c.hasNew },
		why:  func(c *dueCalc) string { return "a newer release " + c.newest.Name + " exists" },
		words: func(c *dueCalc) string {
			return "A newer release " + c.newest.Name + " exists since the last pen test, which ran " + dueAgo(c.days) + "."
		},
	},
	{
		code: DueDays, state: DueStateDue,
		test: func(c *dueCalc) bool { return c.f.Settings.AfterDays > 0 && c.days >= c.f.Settings.AfterDays },
		why:  func(c *dueCalc) string { return "last pen test " + dueAgo(c.days) },
		words: func(c *dueCalc) string {
			return fmt.Sprintf("The last pen test ran %s. The reminder is set to %d days.", dueAgo(c.days), c.f.Settings.AfterDays)
		},
	},
	{
		// Release rule on, git not read, days rule not met: never "not due".
		code: DueGitFailed, state: DueStateUnchecked,
		test:  func(c *dueCalc) bool { return c.release && !c.f.Release.Read },
		words: func(c *dueCalc) string { return DueReleaseUnreadWords(c.f.Release.Code) },
	},
	{
		// Release rule on, git read, but a line of its answer was not: the tag that was not counted may be the newer one, so never "not due".
		code: DueTagsUnread, state: DueStateUnchecked,
		test:  func(c *dueCalc) bool { return c.release && c.f.Release.Read && c.f.Release.Skipped > 0 },
		words: func(c *dueCalc) string { return DueReleaseUnreadWords(DueTagsUnread) },
	},
	{
		code: DueNoTags, state: DueStateNotDue,
		test: func(c *dueCalc) bool { return c.release && len(c.f.Release.Tags) == 0 },
		words: func(c *dueCalc) string {
			return "This project has no release tags reachable from its current commit, so only the days setting applies. The last pen test ran " + dueAgo(c.days) + "."
		},
	},
	{
		code: DueUpToDate, state: DueStateNotDue,
		test: func(c *dueCalc) bool { return true },
		words: func(c *dueCalc) string {
			if c.release {
				return "Nothing is due: no release is newer than the last pen test, which ran " + dueAgo(c.days) + "."
			}
			return "Nothing is due: the last pen test ran " + dueAgo(c.days) + "."
		},
	},
}

// DueReleaseUnreadWords is the sentence for a release check that could not
// run, by its reason code (an unknown code reads as git_failed).
func DueReleaseUnreadWords(code string) string {
	switch code {
	case DueGitUnavailable:
		return "The release check could not run: git was not found on this machine, so Observer cannot read the project's release tags."
	case DueGitRefused:
		return "The release check could not run: Observer does not run git inside a sandbox run's copy of a project, because that copy's git settings could run a program the box chose. Open the project's own folder instead."
	case DueNotARepo:
		return "The release check could not run: this project's folder is not a git repository, so there are no release tags to read."
	case DueFolderGone:
		return "The release check could not run: this project's folder is not on this machine."
	case DueTagsUnread:
		return "The release check is not complete: git listed a release tag that Observer could not read (an odd name or date, or a tag that points at something other than a commit), so a newer release may exist that was not counted."
	}
	return "The release check could not run: git could not read this project's release tags."
}

// dueNewerWords is the sentence added to a verdict when the newest pen test has
// no usable result, so a run that was stopped after seconds or whose result was
// refused never reads as "the last pen test" (it used to, and silenced the
// reminder for the whole window). "" when there is no such run.
func dueNewerWords(f DueFacts) string {
	if f.NewerStart.IsZero() {
		return ""
	}
	const why = "has no kept result (it was stopped early, is still running, has not been checked yet, or its result was refused)"
	started := " The newest pen test, started on " + f.NewerStart.UTC().Format("2006-01-02") + ", " + why
	if !f.HasRun {
		return started + ", so none counts yet."
	}
	return started + ", so this counts from the last one that has, which started on " + f.LastStart.UTC().Format("2006-01-02") + "."
}

// DecideDue walks the rule table and then applies the stored note. A project
// that is Due or unchecked is hidden by a turned-off flag or a snooze date in
// the future; nothing else is changed by the note.
func DecideDue(f DueFacts) DueVerdict {
	c := &dueCalc{f: f}
	if f.HasRun {
		c.days = DueDaysSince(f.Now, f.LastStart)
		c.release = f.Settings.AfterRelease
	}
	if c.release && f.Release.Read {
		c.newest, c.hasNew = NewestDueTagAfter(f.Release.Tags, f.LastStart)
	}
	var v DueVerdict
	for _, r := range dueRules {
		if !r.test(c) {
			continue
		}
		v = DueVerdict{State: r.state, Code: r.code, Days: c.days, Words: r.words(c)}
		if r.why != nil {
			v.Why = r.why(c)
		}
		if r.code == DueGitFailed {
			v.Code = f.Release.Code
			if v.Code == "" {
				v.Code = DueGitFailed
			}
		}
		if r.code == DueRelease {
			v.Tag = c.newest.Name
		}
		break
	}
	if v.State != DueStateDisabled {
		v.Words += dueNewerWords(f)
	}
	// The release rule is on but could not be read, and the project is Due by
	// days: the days answer stands, with a note that the other half was not
	// checked (never read as "no newer release").
	if v.State == DueStateDue && v.Code == DueDays && c.release {
		switch {
		case !f.Release.Read:
			v.ReleaseCheck = f.Release.Code
			if v.ReleaseCheck == "" {
				v.ReleaseCheck = DueGitFailed
			}
		case f.Release.Skipped > 0 && !c.hasNew:
			v.ReleaseCheck = DueTagsUnread
		}
		if v.ReleaseCheck != "" {
			v.ReleaseWords = DueReleaseUnreadWords(v.ReleaseCheck)
		}
	}
	if v.State == DueStateDue || v.State == DueStateUnchecked {
		switch {
		case f.TurnedOff:
			v.HiddenCode, v.State, v.Code = v.Code, DueStateOff, DueTurnedOff
			v.Words = "Due reminders are turned off for this project."
		case f.RemindUntil.After(f.Now):
			v.HiddenCode, v.State, v.Code = v.Code, DueStateReminded, DueRemindedLater
			v.Words = "The Due reminder is hidden until " + f.RemindUntil.UTC().Format("2006-01-02") + " because Remind me later was chosen."
		}
	}
	return v
}

// dueAgo reads a day count: "today", "1 day ago", "41 days ago".
func dueAgo(days int) string {
	switch {
	case days <= 0:
		return "today"
	case days == 1:
		return "1 day ago"
	}
	return fmt.Sprintf("%d days ago", days)
}

// NewestDueTagAfter returns the newest tag whose date is after since.
func NewestDueTagAfter(tags []DueTag, since time.Time) (DueTag, bool) {
	var best DueTag
	found := false
	for _, t := range tags {
		if !t.At.After(since) {
			continue
		}
		if !found || t.At.After(best.At) || (t.At.Equal(best.At) && t.Name > best.Name) {
			best, found = t, true
		}
	}
	return best, found
}

// DueTagArgs is the one git command the release check runs: the tags reachable
// from HEAD (a tag on a side branch is left out), newest first, with the date
// the tag was made. For an annotated tag creatordate is the tagger date and
// objecttype is "tag"; for a lightweight tag it is the commit's date and
// objecttype is "commit".
func DueTagArgs() []string {
	return []string{
		"for-each-ref", "--merged", "HEAD", "--sort=-creatordate",
		"--format=%(refname:short) %(creatordate:iso-strict) %(objecttype)", "refs/tags",
	}
}

// ParseDueTags reads the output of DueTagArgs. A name longer than
// dueTagNameMax is kept with its date and shown cut (the tag counts, only the
// words are shortened). A line that does not read, a tag whose object is neither
// a tag nor a commit, a name with a control character and a date that does not
// parse are never guessed and never dropped silently: each is counted in
// skipped, and a caller that gets skipped above zero says the release half was
// not fully checked (DueTagsUnread), never "nothing is due". The result is
// sorted newest first.
func ParseDueTags(out []byte) (tags []DueTag, skipped int) {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, " ")
		if len(f) != 3 {
			skipped++
			continue
		}
		name, date, kind := f[0], f[1], f[2]
		if kind != "tag" && kind != "commit" {
			skipped++
			continue
		}
		if name == "" || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			skipped++
			continue
		}
		at, err := time.Parse(time.RFC3339, date)
		if err != nil {
			skipped++
			continue
		}
		tags = append(tags, DueTag{Name: dueShownName(name), At: at.UTC()})
	}
	sort.SliceStable(tags, func(i, j int) bool {
		if !tags[i].At.Equal(tags[j].At) {
			return tags[i].At.After(tags[j].At)
		}
		return tags[i].Name > tags[j].Name
	})
	return tags, skipped
}

// dueShownName cuts a tag name to the length a screen shows and stores: the
// first runes and three dots, so a long name is plain about being cut.
func dueShownName(name string) string {
	r := []rune(name)
	if len(r) <= dueTagNameMax {
		return name
	}
	return string(r[:dueTagNameMax-3]) + "..."
}

// The actions of the stored note.
const (
	// DueActionLater hides the reminder for DueRemindDays.
	DueActionLater = "later"
	// DueActionOff turns the reminder off for the project.
	DueActionOff = "off"
	// DueActionShow ends a snooze now.
	DueActionShow = "show"
	// DueActionOn turns the reminder on again for the project.
	DueActionOn = "on"
)

// DueNote is the stored note of one project.
type DueNote struct {
	// RemindUntil hides the reminder until this time (zero: not snoozed).
	RemindUntil time.Time `json:"remind_until,omitempty"`
	// Off turns the reminder off for the project.
	Off bool `json:"off,omitempty"`
}

// Empty reports a note that says nothing, which the store drops.
func (n DueNote) Empty() bool { return n.RemindUntil.IsZero() && !n.Off }

// dueActions is the table of what each action does to the note.
var dueActions = map[string]func(n DueNote, now time.Time) DueNote{
	DueActionLater: func(n DueNote, now time.Time) DueNote {
		n.RemindUntil = now.UTC().Add(DueRemindDays * 24 * time.Hour)
		return n
	},
	DueActionOff: func(n DueNote, now time.Time) DueNote {
		n.Off = true
		return n
	},
	DueActionShow: func(n DueNote, now time.Time) DueNote {
		n.RemindUntil = time.Time{}
		return n
	},
	DueActionOn: func(n DueNote, now time.Time) DueNote {
		n.Off = false
		return n
	},
}

// ApplyDueAction returns the note after the action; ok is false for an action
// the table does not have.
func ApplyDueAction(n DueNote, action string, now time.Time) (DueNote, bool) {
	fn, ok := dueActions[action]
	if !ok {
		return n, false
	}
	return fn(n, now), true
}

// DueActions lists the actions in a fixed order.
func DueActions() []string {
	return []string{DueActionLater, DueActionOff, DueActionShow, DueActionOn}
}
