package host

import (
	"errors"
	"io/fs"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
)

// cpuStatFixture is a cgroup v2 cpu.stat as a 6.x kernel writes it with
// the cpu controller on (the core keys first, then the controller's).
const cpuStatFixture = `usage_usec 123456
user_usec 100000
system_usec 23456
core_sched.force_idle_usec 0
nr_periods 0
nr_throttled 0
throttled_usec 0
nr_bursts 0
burst_usec 0
`

func TestParseCPUStat(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   string
		usec int64
		ok   bool
	}{
		{"full file", cpuStatFixture, 123456, true},
		{"core keys only (no cpu controller)", "usage_usec 7\nuser_usec 5\nsystem_usec 2\nnice_usec 0\n", 7, true},
		{"usage_usec not first", "user_usec 5\nusage_usec 9\n", 9, true},
		{"zero", "usage_usec 0\n", 0, true},
		{"no trailing newline", "usage_usec 42", 42, true},
		{"extra spaces and CRLF", "  usage_usec    42  \r\nuser_usec 1\r\n", 42, true},
		{"empty", "", 0, false},
		{"key missing", "user_usec 5\nsystem_usec 2\n", 0, false},
		{"a key that only starts like it", "usage_usec_total 5\n", 0, false},
		{"not a number", "usage_usec lots\n", 0, false},
		{"negative", "usage_usec -5\n", 0, false},
		{"three fields", "usage_usec 5 6\n", 0, false},
		{"overflows int64", "usage_usec 99999999999999999999\n", 0, false},
	}
	for _, tc := range cases {
		usec, ok := parseCPUStat(tc.in)
		if usec != tc.usec || ok != tc.ok {
			t.Errorf("%s: parseCPUStat = %d, %v; want %d, %v", tc.name, usec, ok, tc.usec, tc.ok)
		}
	}
}

func TestParseMemoryPeak(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		in    string
		bytes int64
		ok    bool
	}{
		{"a peak", "73728000\n", 73728000, true},
		{"no newline", "4096", 4096, true},
		{"zero", "0\n", 0, true},
		{"surrounding space", "  1024 \n", 1024, true},
		{"empty", "", 0, false},
		{"max is not a peak", "max\n", 0, false},
		{"negative", "-1\n", 0, false},
		{"two numbers", "1 2\n", 0, false},
		{"overflows int64", "99999999999999999999\n", 0, false},
	}
	for _, tc := range cases {
		b, ok := parseMemoryPeak(tc.in)
		if b != tc.bytes || ok != tc.ok {
			t.Errorf("%s: parseMemoryPeak = %d, %v; want %d, %v", tc.name, b, ok, tc.bytes, tc.ok)
		}
	}
}

func TestUsecDuration(t *testing.T) {
	t.Parallel()
	cases := []struct {
		usec int64
		want time.Duration
		ok   bool
	}{
		{0, 0, true},
		{1500, 1500 * time.Microsecond, true},
		{math.MaxInt64 / 1000, time.Duration(math.MaxInt64/1000) * time.Microsecond, true},
		{math.MaxInt64/1000 + 1, 0, false},
		{-1, 0, false},
	}
	for _, tc := range cases {
		got, ok := usecDuration(tc.usec)
		if got != tc.want || ok != tc.ok {
			t.Errorf("usecDuration(%d) = %v, %v; want %v, %v", tc.usec, got, ok, tc.want, tc.ok)
		}
	}
}

// TestCgroupUsageFiles: a missing, unreadable or unparseable file leaves
// its value not measured, never an error.
func TestCgroupUsageFiles(t *testing.T) {
	t.Parallel()
	errRead := errors.New("read failed")
	cases := []struct {
		name  string
		files map[string]string
		errs  map[string]error
		want  runUsage
	}{
		{
			"both files",
			map[string]string{"cpu.stat": cpuStatFixture, "memory.peak": "8388608\n"},
			nil,
			runUsage{cpu: 123456 * time.Microsecond, cpuOK: true, peak: 8 << 20, peakOK: true},
		},
		{
			"no memory.peak (old kernel, or no memory controller)",
			map[string]string{"cpu.stat": cpuStatFixture},
			nil,
			runUsage{cpu: 123456 * time.Microsecond, cpuOK: true},
		},
		{"no files (the cgroup is gone)", nil, nil, runUsage{}},
		{
			"cpu.stat unreadable",
			map[string]string{"memory.peak": "4096"},
			map[string]error{"cpu.stat": errRead},
			runUsage{peak: 4096, peakOK: true},
		},
		{"garbage in both", map[string]string{"cpu.stat": "nonsense", "memory.peak": "max"}, nil, runUsage{}},
	}
	for _, tc := range cases {
		read := func(name string) ([]byte, error) {
			if err := tc.errs[name]; err != nil {
				return nil, err
			}
			s, ok := tc.files[name]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return []byte(s), nil
		}
		if got := cgroupUsage(read); got != tc.want {
			t.Errorf("%s: cgroupUsage = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// fakeGroup is a procGroup that may also read usage, standing in for the
// group types of every OS.
type fakeGroup struct {
	u runUsage
}

func (fakeGroup) kill()              {}
func (fakeGroup) count() (int, bool) { return 0, false }
func (fakeGroup) close()             {}

// readingGroup is a fakeGroup that is a usageReader.
type readingGroup struct{ fakeGroup }

func (g readingGroup) usage() runUsage { return g.u }

// TestResultUsageNotMeasuredOffLinux: the usage table reads a run only on
// Linux under its own cgroup v2; on every other OS and rung (macOS, the
// BSDs, Windows' job object, a process group, the pid namespace) the usage
// fields stay not measured even when the group could answer, and a group
// that cannot read leaves them not measured everywhere.
func TestResultUsageNotMeasuredOffLinux(t *testing.T) {
	t.Parallel()
	read := runUsage{cpu: time.Second, cpuOK: true, peak: 1 << 20, peakOK: true}
	rungs := []extrun.Rung{extrun.RungJobObject, extrun.RungCgroup, extrun.RungPIDNamespace, extrun.RungProcessGroup, extrun.RungProcess}
	oses := []string{"linux", "windows", "darwin", "freebsd", "netbsd", "openbsd", "dragonfly", "solaris", "illumos", "aix", "android", "plan9"}
	for _, goos := range oses {
		for _, rung := range rungs {
			want := goos == "linux" && rung == extrun.RungCgroup
			if got := readsUsage(goos, rung); got != want {
				t.Errorf("readsUsage(%s, %s) = %v, want %v", goos, rung, got, want)
			}
			got := usageOf(goos, rung, readingGroup{fakeGroup{u: read}})
			if want && got != read {
				t.Errorf("%s %s: a reading group was not read: %+v", goos, rung, got)
			}
			if !want && got != (runUsage{}) {
				t.Errorf("%s %s: usage read where the table names none: %+v", goos, rung, got)
			}
			if got := usageOf(goos, rung, fakeGroup{u: read}); got != (runUsage{}) {
				t.Errorf("%s %s: a group that cannot read reported %+v", goos, rung, got)
			}
		}
	}

	// Nothing read: the facts say not measured, with zero values, whatever
	// they held before.
	f := extrun.ExecFacts{CPU: time.Hour, CPUMeasured: true, PeakMemoryBytes: 7, PeakMemoryMeasured: true}
	setUsage(&f, runUsage{})
	if f.CPU != 0 || f.CPUMeasured || f.PeakMemoryBytes != 0 || f.PeakMemoryMeasured {
		t.Fatalf("unread usage left %+v", f)
	}
	setUsage(&f, runUsage{cpu: 3 * time.Millisecond, cpuOK: true})
	if f.CPU != 3*time.Millisecond || !f.CPUMeasured || f.PeakMemoryMeasured {
		t.Fatalf("a CPU-only read set %+v", f)
	}
}

// TestStartupOf: the startup table takes, top-down, the exec-mode
// trampoline's close-on-exec pipe end, then the trampoline's ready report,
// then the direct start's return; a moment before the run's start is no
// reading.
func TestStartupOf(t *testing.T) {
	t.Parallel()
	start := time.Now()
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	mk := func(tramp bool, mode string, ready, end time.Time) *launch {
		l := &launch{tramp: tramp, setup: rungSetup{mode: mode}, status: newStatusLog()}
		l.status.readyAt, l.status.endAt = ready, end
		return l
	}
	cases := []struct {
		name    string
		l       *launch
		started time.Time
		want    time.Duration
		ok      bool
	}{
		{"exec mode: the pipe closed at the exec", mk(true, modeExec, at(5), at(7)), at(9), 7 * time.Millisecond, true},
		{"exec mode, pipe not closed yet: the ready report", mk(true, modeExec, at(5), time.Time{}), at(9), 5 * time.Millisecond, true},
		// "supervise" is modeSupervise, spelled out: that constant is Unix
		// only and this test runs on every OS.
		{"supervisor: its pipe end is the run's end, so the ready report", mk(true, "supervise", at(5), at(900)), at(9), 5 * time.Millisecond, true},
		{"no trampoline: the start returned", mk(false, modeExec, time.Time{}, time.Time{}), at(3), 3 * time.Millisecond, true},
		{"no trampoline on Windows (no mode)", mk(false, "", time.Time{}, time.Time{}), at(4), 4 * time.Millisecond, true},
		{"a moment before the start", mk(false, "", time.Time{}, time.Time{}), start.Add(-time.Millisecond), 0, false},
	}
	for _, tc := range cases {
		got, ok := startupOf(tc.l, start, tc.started)
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s: startupOf = %v, %v; want %v, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

// TestStatusLogTimes: the ready report and the pipe's end are stamped as
// they arrive.
func TestStatusLogTimes(t *testing.T) {
	t.Parallel()
	l := newStatusLog()
	if r, e := l.times(); !r.IsZero() || !e.IsZero() {
		t.Fatalf("a fresh log has times %v %v", r, e)
	}
	before := time.Now()
	l.read(strings.NewReader(`{"ev":"started"}` + "\n" + `{"ev":"ready"}` + "\n" + `{"ev":"ready"}` + "\n"))
	r, e := l.times()
	if r.Before(before) || e.Before(r) {
		t.Fatalf("ready %v end %v, read began %v", r, e, before)
	}
	l2 := newStatusLog()
	l2.read(strings.NewReader(`{"ev":"started"}` + "\n"))
	if r, e := l2.times(); !r.IsZero() || e.IsZero() {
		t.Fatalf("no ready message: ready %v end %v", r, e)
	}
}
