package sdksandbox

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

var life = Lifetime{Step: 15 * time.Minute, Max: 24 * time.Hour}

func TestCheckCreate(t *testing.T) {
	t.Parallel()
	c, ref := CheckCreate(CreateRequest{}, life)
	if ref != nil || c.Network != NetworkNone || c.TTL != 15*time.Minute || c.MinIsolation != "" || c.Profile != "" {
		t.Fatalf("defaults: %+v %v", c, ref)
	}
	c, _ = CheckCreate(CreateRequest{TTLSeconds: 5}, life)
	if c.TTL != MinTTL {
		t.Fatalf("ttl raised to the minimum: %v", c.TTL)
	}
	c, _ = CheckCreate(CreateRequest{TTLSeconds: 99999, Network: "Internet", MinIsolation: "hw_vm", Profile: "py-data"}, life)
	if c.TTL != 15*time.Minute || c.Network != NetworkInternet || c.MinIsolation != vocab.ClassHWVM {
		t.Fatalf("a first lifetime is at most the step: %+v", c)
	}
	c, _ = CheckCreate(CreateRequest{Profile: "(default)"}, life)
	if c.Profile != "" {
		t.Fatalf("the default profile key is the default profile: %+v", c)
	}
	for _, bad := range []CreateRequest{
		{Network: "open"}, {MinIsolation: "none"}, {MinIsolation: "steel"}, {Profile: "../x"}, {RunID: "a b"}, {TTLSeconds: -1},
	} {
		if _, ref := CheckCreate(bad, life); ref == nil || ref.Status != 400 || !strings.HasSuffix(ref.Message, ".") {
			t.Errorf("%+v: %v", bad, ref)
		}
	}
}

func TestLifetimeFill(t *testing.T) {
	t.Parallel()
	if l := (Lifetime{}).Fill(); l.Step != 15*time.Minute || l.Max != 24*time.Hour {
		t.Fatalf("defaults %+v", l)
	}
	if l := (Lifetime{Step: time.Hour, Max: time.Minute}).Fill(); l.Max != time.Hour {
		t.Fatalf("max never below the step %+v", l)
	}
}

func TestPlanExtend(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name         string
		deadline     time.Time
		now          time.Time
		seconds      int
		wantDeadline time.Time
		wantAdd      int
		code         string
	}{
		{"default step from now", created.Add(15 * time.Minute), created.Add(10 * time.Minute), 0, created.Add(25 * time.Minute), 10, ""},
		{"asked above the step is the step", created.Add(15 * time.Minute), created.Add(14 * time.Minute), 7200, created.Add(29 * time.Minute), 14, ""},
		{"asked below the minimum is the minimum", created.Add(15 * time.Minute), created.Add(14*time.Minute + 30*time.Second), 1, created.Add(15*time.Minute + 30*time.Second), 1, ""},
		{"not past the deadline changes nothing", created.Add(15 * time.Minute), created, 60, created.Add(15 * time.Minute), 0, ""},
		{"stops at the cap", created.Add(24*time.Hour - 5*time.Minute), created.Add(24*time.Hour - 6*time.Minute), 0, created.Add(24 * time.Hour), 5, ""},
		{"at the cap is refused", created.Add(24 * time.Hour), created.Add(24*time.Hour - time.Minute), 0, time.Time{}, 0, CodeLifetimeCap},
		{"negative is refused", created.Add(15 * time.Minute), created, -1, time.Time{}, 0, CodeBadRequest},
	}
	for _, tc := range cases {
		got, ref := life.PlanExtend(created, tc.deadline, tc.now, tc.seconds)
		switch {
		case tc.code != "":
			if ref == nil || ref.Code != tc.code {
				t.Errorf("%s: want %s, got %+v %v", tc.name, tc.code, got, ref)
			}
		case ref != nil:
			t.Errorf("%s: refused %v", tc.name, ref)
		case !got.Deadline.Equal(tc.wantDeadline) || got.AddMinutes != tc.wantAdd:
			t.Errorf("%s: got %v +%d, want %v +%d", tc.name, got.Deadline, got.AddMinutes, tc.wantDeadline, tc.wantAdd)
		}
	}
}

func TestPickBackend(t *testing.T) {
	t.Parallel()
	rows := []BackendRow{
		{ID: "bwrap", Listed: true, Selected: true},
		{ID: "nodeA", AppBoxes: true, Listed: true, Selected: false},
		{ID: "nodeB", AppBoxes: true, Listed: true, Selected: true},
		{ID: "nodeC", AppBoxes: true, Listed: false, Selected: true},
	}
	cases := []struct {
		name, configured, want, why string
	}{
		{"auto takes the first listed, selected row that holds app boxes", "", "nodeB", ""},
		{"configured and fine", "nodeB", "nodeB", ""},
		{"configured unknown", "nope", "", "not a sandbox backend"},
		{"configured cannot hold app boxes", "bwrap", "", "cannot hold"},
		{"configured not listed", "nodeC", "", "not in [terminal.sandbox].backends"},
		{"configured not selected", "nodeA", "", "off in this build"},
	}
	for _, tc := range cases {
		got, ref := PickBackend(tc.configured, rows)
		switch {
		case tc.why == "" && (ref != nil || got != tc.want):
			t.Errorf("%s: %q %v", tc.name, got, ref)
		case tc.why != "" && (ref == nil || ref.Code != CodeNoBackend || ref.Status != 503 || !strings.Contains(ref.Message, tc.why)):
			t.Errorf("%s: %v", tc.name, ref)
		}
	}
	if _, ref := PickBackend("", rows[:1]); ref == nil || ref.Code != CodeNoBackend {
		t.Fatalf("no row holds app boxes: %v", ref)
	}
}

func TestFloorIsTheStrongest(t *testing.T) {
	t.Parallel()
	if Floor("", vocab.ClassContainer, vocab.ClassProcess) != vocab.ClassContainer {
		t.Fatal("container wins over process")
	}
	if Floor(vocab.ClassProcess, "", vocab.ClassHWVM) != vocab.ClassHWVM {
		t.Fatal("the org's hw_vm wins")
	}
	if Floor("", vocab.ClassNone) != "" {
		t.Fatal("no floor")
	}
}

func TestTierAndNetworkWord(t *testing.T) {
	t.Parallel()
	if Tier("", NetworkNone) != vocab.TierNone || Tier("", NetworkInternet) != vocab.TierInternet || Tier("py", NetworkNone) != vocab.TierInternet {
		t.Fatal("Tier")
	}
	if NetworkWord("", NetworkNone) != NetworkNone || NetworkWord("none", NetworkInternet) != NetworkNone || NetworkWord("limited", NetworkNone) != NetworkInternet {
		t.Fatal("NetworkWord")
	}
}

func TestBoxPathStaysInTheWorkspace(t *testing.T) {
	t.Parallel()
	ok := map[string]string{"a.py": "/workspace/a.py", "src/./x/y.txt": "/workspace/src/x/y.txt", "x/": "/workspace/x"}
	for in, want := range ok {
		if got, ref := BoxPath(in); ref != nil || got != want {
			t.Errorf("%q: %q %v", in, got, ref)
		}
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../../b", "a/..", ".", "a\\b", "a\x00b", "a\nb", strings.Repeat("a", 300)} {
		if _, ref := BoxPath(bad); ref == nil {
			t.Errorf("%q passed", bad)
		}
	}
}

func TestCheckFilesBounds(t *testing.T) {
	t.Parallel()
	dec := base64.StdEncoding.DecodeString
	fs, ref := CheckFiles([]FileIn{{Path: "a.txt", Content: "hi"}, {Path: "b.bin", ContentB64: base64.StdEncoding.EncodeToString([]byte{0, 1})}}, dec)
	if ref != nil || len(fs) != 2 || string(fs[0].Data) != "hi" || fs[1].Data[1] != 1 || fs[0].Mode != 0o644 {
		t.Fatalf("%+v %v", fs, ref)
	}
	big := strings.Repeat("x", MaxFileBytes+1)
	many := make([]FileIn, MaxFiles+1)
	for i := range many {
		many[i] = FileIn{Path: "f" + string(rune('a'+i%26)) + strings.Repeat("x", i)}
	}
	for name, in := range map[string][]FileIn{
		"none": nil, "too many": many, "too big": {{Path: "a", Content: big}},
		"both": {{Path: "a", Content: "x", ContentB64: "eA=="}}, "bad b64": {{Path: "a", ContentB64: "!!"}},
		"twice": {{Path: "a"}, {Path: "./a"}}, "escape": {{Path: "../a"}},
	} {
		if _, ref := CheckFiles(in, dec); ref == nil {
			t.Errorf("%s passed", name)
		}
	}
}

func TestCheckExecAndLimits(t *testing.T) {
	t.Parallel()
	e, ref := CheckExec(ExecRequest{Code: "print(1)"})
	if ref != nil || e.Runtime != "python" || e.Limits[LimitWallMS] != DefaultWallMS || e.Limits[LimitOutputBytes] != DefaultOutput {
		t.Fatalf("%+v %v", e, ref)
	}
	e, _ = CheckExec(ExecRequest{Argv: []string{"ls"}, Limits: map[string]int64{LimitWallMS: 1 << 40}})
	if e.Limits[LimitWallMS] != MaxWallMS || e.Runtime != "" {
		t.Fatalf("wall clamped: %+v", e)
	}
	for name, r := range map[string]ExecRequest{
		"empty": {}, "both": {Argv: []string{"ls"}, Code: "x"}, "runtime": {Code: "x", Runtime: "ruby"},
		"runtime with argv": {Argv: []string{"ls"}, Runtime: "python"},
		"limit name":        {Argv: []string{"ls"}, Limits: map[string]int64{"cpu_ms": 1}}, "limit zero": {Argv: []string{"ls"}, Limits: map[string]int64{LimitWallMS: 0}},
		"env": {Argv: []string{"ls"}, Env: map[string]string{"A=B": "x"}}, "nul": {Argv: []string{"a\x00"}},
		"env nul": {Argv: []string{"ls"}, Env: map[string]string{"A": "x\x00"}},
	} {
		if _, ref := CheckExec(r); ref == nil {
			t.Errorf("%s passed", name)
		}
	}
}

func TestQuotaRefusalsAreSentences(t *testing.T) {
	t.Parallel()
	q := Quota{}.Fill()
	if q != DefaultQuota {
		t.Fatalf("fill %+v", q)
	}
	if _, ref := q.PlanBox("bot", Usage{OpenBoxes: 2}, time.Minute); ref == nil || ref.Status != 429 || ref.Code != CodeQuotaExceeded || !strings.Contains(ref.Message, "Stop one") {
		t.Fatalf("boxes at once: %v", ref)
	}
	if _, ref := q.PlanBox("bot", Usage{BoxMinutesToday: 240}, time.Minute); ref == nil || !strings.Contains(ref.Message, "tomorrow") {
		t.Fatalf("box minutes: %v", ref)
	}
	ttl, ref := q.PlanBox("bot", Usage{BoxMinutesToday: 235}, time.Hour)
	if ref != nil || ttl != 5*time.Minute {
		t.Fatalf("ttl lowered to what is left: %v %v", ttl, ref)
	}
	if m, ref := q.PlanExtendMinutes("bot", Usage{BoxMinutesToday: 238}, 15); ref != nil || m != 2 {
		t.Fatalf("extension lowered to what is left: %d %v", m, ref)
	}
	if _, ref := q.PlanExtendMinutes("bot", Usage{BoxMinutesToday: 240}, 15); ref == nil || ref.Code != CodeQuotaExceeded {
		t.Fatalf("no minutes left: %v", ref)
	}
	if ref := q.CheckRun("bot", Usage{RunsLastMinute: 30}); ref == nil || !strings.Contains(ref.Message, "last minute") {
		t.Fatalf("runs per minute: %v", ref)
	}
	now := time.Now()
	n, keep := RunsInLastMinute([]time.Time{now.Add(-2 * time.Minute), now.Add(-10 * time.Second)}, now)
	if n != 1 || len(keep) != 1 {
		t.Fatal(n, keep)
	}
}

func TestProfileRefusalAndLabels(t *testing.T) {
	t.Parallel()
	if ref := ProfileRefusal("bot", "py"); ref.Status != 403 || ref.Code != CodeProfileNotAllowed || !strings.Contains(ref.Message, "--profile") {
		t.Fatalf("%v", ref)
	}
	if ref := ProfileRefusal("bot", ""); !strings.Contains(ref.Message, "default profile") {
		t.Fatalf("%v", ref)
	}
	l := RunLabel("app_00ff", 3)
	if l != "sdk-00ff-3" || !IsSDKRun(l) || IsSDKRun("run-1") {
		t.Fatal(l)
	}
	lab := Labels("observer-run", l, "app_00ff", "r1")
	if lab["observer-run"] != l || lab[LabelApp] != "app_00ff" || lab[LabelSDKRun] != "r1" {
		t.Fatal(lab)
	}
}

func TestSentence(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"": "Something went wrong.", "no box": "No box.", "Done!": "Done!"} {
		if got := Sentence(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// TestRuntimeCodePath (S3): two executions in one box write their code to
// different files.
func TestRuntimeCodePath(t *testing.T) {
	rt, ref := RuntimeFor("python")
	if ref != nil {
		t.Fatal(ref)
	}
	a, b := rt.CodePath("sdkx_a"), rt.CodePath("sdkx_b")
	if a == b || a != "/workspace/.sbo-run/sdkx_a/main.py" {
		t.Errorf("code paths %q %q", a, b)
	}
}
