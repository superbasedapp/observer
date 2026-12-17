package secassess

import (
	"strings"
	"testing"
	"time"
)

func dueClock(day int) time.Time {
	return time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC).AddDate(0, 0, day)
}

// TestDecideDue walks the rule table: one case per row, the days boundary, and
// the three ways a project that would be Due is hidden or not checked.
func TestDecideDue(t *testing.T) {
	on := DueSettings{AfterRelease: true, AfterDays: 30}
	last := dueClock(-41)
	readTags := func(tags ...DueTag) DueReleaseFacts { return DueReleaseFacts{Read: true, Tags: tags} }
	base := func(mod func(*DueFacts)) DueFacts {
		f := DueFacts{Now: dueClock(0), Settings: on, HasRun: true, RunID: "r1", LastStart: last, Release: readTags()}
		if mod != nil {
			mod(&f)
		}
		return f
	}
	cases := []struct {
		name      string
		f         DueFacts
		state     string
		code      string
		wantWhy   string
		wantWords string
	}{
		{"settings off, run", base(func(f *DueFacts) { f.Settings = DueSettings{} }), DueStateDisabled, DueSettingsOff, "", "off in Settings"},
		{"settings off, no run, without_run off", base(func(f *DueFacts) { f.Settings = DueSettings{}; f.HasRun = false }), DueStateDisabled, DueSettingsOff, "", ""},
		{"run history unreadable is unchecked, not no run", base(func(f *DueFacts) { f.HasRun = false; f.RunsUnreadable = true }), DueStateUnchecked, DueRunsUnreadable, "", "cannot be read"},
		{"run history unreadable but all rules off", base(func(f *DueFacts) { f.HasRun = false; f.RunsUnreadable = true; f.Settings = DueSettings{} }), DueStateDisabled, DueSettingsOff, "", ""},
		{"no run, without_run on", base(func(f *DueFacts) { f.HasRun = false; f.Settings.WithoutRun = true }), DueStateDue, DueNoRun, "no pen test yet", ""},
		{"no run, without_run off", base(func(f *DueFacts) { f.HasRun = false }), DueStateNotDue, DueNoRunYet, "", "nothing to repeat"},
		{"newer annotated or light tag", base(func(f *DueFacts) {
			f.Release = readTags(DueTag{"v1.1.0", dueClock(-3)}, DueTag{"v1.0.0", dueClock(-90)})
		}), DueStateDue, DueRelease, "a newer release v1.1.0 exists", "since the last pen test"},
		{"newest of several newer tags wins", base(func(f *DueFacts) {
			f.Release = readTags(DueTag{"v1.0.1", dueClock(-20)}, DueTag{"v1.2.0", dueClock(-2)})
		}), DueStateDue, DueRelease, "a newer release v1.2.0 exists", ""},
		{"tag older than the run", base(func(f *DueFacts) { f.Release = readTags(DueTag{"v1.0.0", dueClock(-90)}) }), DueStateDue, DueDays, "last pen test 41 days ago", "30 days"},
		{"tag exactly at the run start is not newer", base(func(f *DueFacts) { f.Release = readTags(DueTag{"v1.0.0", last}); f.Settings.AfterDays = 0 }), DueStateNotDue, DueUpToDate, "", "no release is newer"},
		{"no tags, young run", base(func(f *DueFacts) { f.LastStart = dueClock(-5) }), DueStateNotDue, DueNoTags, "", "no release tags"},
		{"no tags, old run: due only by days", base(nil), DueStateDue, DueDays, "last pen test 41 days ago", ""},
		{"days boundary: 29 days is not due", base(func(f *DueFacts) { f.LastStart = dueClock(-29); f.Release = readTags(DueTag{"v0.9", dueClock(-90)}) }), DueStateNotDue, DueUpToDate, "", ""},
		{"days boundary: 30 days is due", base(func(f *DueFacts) { f.LastStart = dueClock(-30) }), DueStateDue, DueDays, "last pen test 30 days ago", ""},
		{"days rule off", base(func(f *DueFacts) { f.Settings.AfterDays = 0 }), DueStateNotDue, DueNoTags, "", ""},
		{"days rule negative is off", base(func(f *DueFacts) { f.Settings.AfterDays = -5 }), DueStateNotDue, DueNoTags, "", ""},
		{"release rule off ignores a newer tag", base(func(f *DueFacts) {
			f.Settings.AfterRelease = false
			f.LastStart = dueClock(-5)
			f.Release = readTags(DueTag{"v9", dueClock(-1)})
		}), DueStateNotDue, DueUpToDate, "", "Nothing is due"},
		{"run in the future reads as today", base(func(f *DueFacts) { f.LastStart = dueClock(2) }), DueStateNotDue, DueNoTags, "", "today"},
		{"git not found, days not met: unchecked, never not due", base(func(f *DueFacts) {
			f.LastStart = dueClock(-5)
			f.Release = DueReleaseFacts{Code: DueGitUnavailable}
		}), DueStateUnchecked, DueGitUnavailable, "", "git was not found"},
		{"not a repo, days not met", base(func(f *DueFacts) { f.LastStart = dueClock(-5); f.Release = DueReleaseFacts{Code: DueNotARepo} }), DueStateUnchecked, DueNotARepo, "", "not a git repository"},
		{"git refused", base(func(f *DueFacts) { f.LastStart = dueClock(-5); f.Release = DueReleaseFacts{Code: DueGitRefused} }), DueStateUnchecked, DueGitRefused, "", "sandbox run's copy"},
		{"folder gone", base(func(f *DueFacts) { f.LastStart = dueClock(-5); f.Release = DueReleaseFacts{Code: DueFolderGone} }), DueStateUnchecked, DueFolderGone, "", "not on this machine"},
		{"unknown unread code reads as git failed", base(func(f *DueFacts) { f.LastStart = dueClock(-5); f.Release = DueReleaseFacts{} }), DueStateUnchecked, DueGitFailed, "", "could not read"},
		{"git unreadable but days met: due by days with a note", base(func(f *DueFacts) { f.Release = DueReleaseFacts{Code: DueGitUnavailable} }), DueStateDue, DueDays, "last pen test 41 days ago", ""},
		{"a line of git's answer was not read and no read tag is newer: unchecked, never not due", base(func(f *DueFacts) {
			f.LastStart = dueClock(-5)
			f.Release = DueReleaseFacts{Read: true, Tags: []DueTag{{"v1.0.0", dueClock(-90)}}, Skipped: 1}
		}), DueStateUnchecked, DueTagsUnread, "", "not complete"},
		{"nothing read at all of a non-empty answer is the same", base(func(f *DueFacts) {
			f.LastStart = dueClock(-5)
			f.Release = DueReleaseFacts{Read: true, Skipped: 3}
		}), DueStateUnchecked, DueTagsUnread, "", "not complete"},
		{"a line was not read but a read tag is newer: due by release", base(func(f *DueFacts) {
			f.LastStart = dueClock(-5)
			f.Release = DueReleaseFacts{Read: true, Tags: []DueTag{{"v2.0.0", dueClock(-1)}}, Skipped: 2}
		}), DueStateDue, DueRelease, "a newer release v2.0.0 exists", ""},
		{"a line was not read and the days rule is met: due by days, the release half said not checked", base(func(f *DueFacts) {
			f.Release = DueReleaseFacts{Read: true, Tags: []DueTag{{"v1.0.0", dueClock(-90)}}, Skipped: 1}
		}), DueStateDue, DueDays, "last pen test 41 days ago", ""},
		{"the newest pen test has no kept result: the line says so with the date of the last that did", base(func(f *DueFacts) { f.NewerStart = dueClock(-2) }), DueStateDue, DueDays, "last pen test 41 days ago", "started on 2026-11-29, has no kept result"},
		{"the same, and the counted run is named in the line", base(func(f *DueFacts) { f.NewerStart = dueClock(-2) }), DueStateDue, DueDays, "", "which started on 2026-10-21"},
		{"the newest has no kept result and nothing else counts: no pen test yet, not up to date", base(func(f *DueFacts) {
			f.HasRun = false
			f.NewerStart = dueClock(-2)
		}), DueStateNotDue, DueNoRunYet, "", "none counts yet"},
		{"the same with without_run on is Due as no pen test yet", base(func(f *DueFacts) {
			f.HasRun = false
			f.Settings.WithoutRun = true
			f.NewerStart = dueClock(-2)
		}), DueStateDue, DueNoRun, "no pen test yet", "No pen test with a kept result"},
		{"a young counted run with an unusable newer one is not due and says so", base(func(f *DueFacts) {
			f.LastStart = dueClock(-5)
			f.NewerStart = dueClock(-1)
		}), DueStateNotDue, DueNoTags, "", "started on 2026-11-30"},
		{"turned off hides a due project", base(func(f *DueFacts) { f.TurnedOff = true }), DueStateOff, DueTurnedOff, "last pen test 41 days ago", "turned off for this project"},
		{"snooze in the future hides a due project", base(func(f *DueFacts) { f.RemindUntil = dueClock(3) }), DueStateReminded, DueRemindedLater, "last pen test 41 days ago", "hidden until 2026-12-04"},
		{"snooze in the past shows it again", base(func(f *DueFacts) { f.RemindUntil = dueClock(-1) }), DueStateDue, DueDays, "last pen test 41 days ago", ""},
		{"snooze ends at its date", base(func(f *DueFacts) { f.RemindUntil = dueClock(0) }), DueStateDue, DueDays, "", ""},
		{"turned off hides an unchecked project too", base(func(f *DueFacts) {
			f.LastStart = dueClock(-5)
			f.Release = DueReleaseFacts{Code: DueNotARepo}
			f.TurnedOff = true
		}), DueStateOff, DueTurnedOff, "", ""},
		{"turned off says nothing about a project that is not due", base(func(f *DueFacts) { f.LastStart = dueClock(-5); f.TurnedOff = true }), DueStateNotDue, DueNoTags, "", ""},
		{"off beats snooze", base(func(f *DueFacts) { f.TurnedOff = true; f.RemindUntil = dueClock(3) }), DueStateOff, DueTurnedOff, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := DecideDue(tc.f)
			if v.State != tc.state || v.Code != tc.code {
				t.Fatalf("got state %q code %q (%q), want %q %q", v.State, v.Code, v.Words, tc.state, tc.code)
			}
			if tc.wantWhy != "" && v.Why != tc.wantWhy {
				t.Errorf("why = %q, want %q", v.Why, tc.wantWhy)
			}
			if tc.wantWords != "" && !strings.Contains(v.Words, tc.wantWords) {
				t.Errorf("words = %q, want it to contain %q", v.Words, tc.wantWords)
			}
			if strings.ContainsRune(v.Words+v.Why+v.ReleaseWords, '—') {
				t.Errorf("an em dash in the words: %q", v.Words)
			}
			if v.Words == "" {
				t.Error("a verdict with no words")
			}
		})
	}
	// Due by days with the release check unread carries the note about it.
	v := DecideDue(base(func(f *DueFacts) { f.Release = DueReleaseFacts{Code: DueGitUnavailable} }))
	if v.ReleaseCheck != DueGitUnavailable || !strings.Contains(v.ReleaseWords, "could not run") {
		t.Errorf("due by days with git unread must say the release check could not run: %+v", v)
	}
	// The same note when part of the answer was not read.
	v = DecideDue(base(func(f *DueFacts) { f.Release = DueReleaseFacts{Read: true, Skipped: 1} }))
	if v.ReleaseCheck != DueTagsUnread || !strings.Contains(v.ReleaseWords, "not complete") {
		t.Errorf("due by days with a line unread must say the release half is not complete: %+v", v)
	}
	// A hidden project keeps the code it hides.
	if h := DecideDue(base(func(f *DueFacts) { f.TurnedOff = true })); h.HiddenCode != DueDays || h.Why == "" {
		t.Errorf("a turned-off project keeps what it hides: %+v", h)
	}
}

// TestParseDueTags reads git's own format for both tag kinds. What it cannot
// read is never dropped silently: each line is counted in skipped, and a name
// that is only too long is kept (cut for display), so a newer release can never
// read as "nothing is due".
func TestParseDueTags(t *testing.T) {
	out := []byte("v1.1.0 2026-12-10T10:00:00+00:00 tag\n" +
		"v1.0.1 2026-12-05T10:00:00+02:00 commit\n" +
		"junk\n" +
		"v-tree 2026-12-06T10:00:00+00:00 tree\n" +
		"v-bad-date yesterday commit\n" +
		"v1.0.0 2026-11-01T10:00:00+00:00 commit\n")
	tags, skipped := ParseDueTags(out)
	if len(tags) != 3 || skipped != 3 {
		t.Fatalf("tags = %+v skipped=%d", tags, skipped)
	}
	if tags[0].Name != "v1.1.0" || tags[1].Name != "v1.0.1" || tags[2].Name != "v1.0.0" {
		t.Errorf("not newest first: %+v", tags)
	}
	if !tags[1].At.Equal(time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("offset not applied: %v", tags[1].At)
	}
	if tags, skipped := ParseDueTags(nil); skipped != 0 || len(tags) != 0 {
		t.Errorf("no output is no tags and nothing skipped: %+v %d", tags, skipped)
	}
	if tags, skipped := ParseDueTags([]byte("a format git changed\nsomething else\n")); len(tags) != 0 || skipped != 2 {
		t.Errorf("lines that do not read are counted, never read as no tags: %+v %d", tags, skipped)
	}
	// A name over the shown length is kept: the tag counts, only its name is cut.
	long := strings.Repeat("r", dueTagNameMax+50)
	tags, skipped = ParseDueTags([]byte(long + " 2026-12-10T10:00:00+00:00 commit\n"))
	if len(tags) != 1 || skipped != 0 {
		t.Fatalf("a long name must be kept, not skipped: %+v skipped=%d", tags, skipped)
	}
	if n := len([]rune(tags[0].Name)); n != dueTagNameMax || !strings.HasSuffix(tags[0].Name, "...") || !tags[0].At.Equal(time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("a long name is cut to %d runes with its date kept: %q (%d runes)", dueTagNameMax, tags[0].Name, n)
	}
	// And a newer long-named tag makes the project Due by release (the end to end of the bug: it used to read "Nothing is due").
	v := DecideDue(DueFacts{Now: dueClock(0), Settings: DueSettings{AfterRelease: true, AfterDays: 30}, HasRun: true, LastStart: dueClock(-5), Release: DueReleaseFacts{Read: true, Tags: tags, Skipped: skipped}})
	if v.State != DueStateDue || v.Code != DueRelease {
		t.Errorf("a newer tag with a long name must make the project Due: %+v", v)
	}
	if got := strings.Join(DueTagArgs(), " "); !strings.Contains(got, "--merged HEAD") || !strings.Contains(got, "refs/tags") {
		t.Errorf("args %q", got)
	}
}

// TestApplyDueAction pins what each action does to the stored note.
func TestApplyDueAction(t *testing.T) {
	now := dueClock(0)
	cases := []struct {
		name   string
		in     DueNote
		action string
		want   DueNote
		ok     bool
	}{
		{"later sets seven days", DueNote{}, DueActionLater, DueNote{RemindUntil: now.AddDate(0, 0, 7)}, true},
		{"later keeps off", DueNote{Off: true}, DueActionLater, DueNote{Off: true, RemindUntil: now.AddDate(0, 0, 7)}, true},
		{"off", DueNote{}, DueActionOff, DueNote{Off: true}, true},
		{"show ends a snooze", DueNote{RemindUntil: now.AddDate(0, 0, 3)}, DueActionShow, DueNote{}, true},
		{"show leaves off alone", DueNote{Off: true, RemindUntil: now.AddDate(0, 0, 3)}, DueActionShow, DueNote{Off: true}, true},
		{"on turns it back on", DueNote{Off: true}, DueActionOn, DueNote{}, true},
		{"unknown", DueNote{}, "start", DueNote{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ApplyDueAction(tc.in, tc.action, now)
			if ok != tc.ok || !got.RemindUntil.Equal(tc.want.RemindUntil) || got.Off != tc.want.Off {
				t.Errorf("got %+v ok=%v, want %+v ok=%v", got, ok, tc.want, tc.ok)
			}
		})
	}
	if DueRemindDays != 7 {
		t.Errorf("the default snooze is seven days, got %d", DueRemindDays)
	}
}
