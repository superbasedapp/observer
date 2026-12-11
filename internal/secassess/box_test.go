package secassess

import (
	"strings"
	"testing"
)

// fitRow is a sandbox row that can run the kind. Its id is deliberately not the
// name of any real backend: the rules read what a row can do, never what it is called.
func fitRow(id string) BoxRowFacts {
	return BoxRowFacts{
		ID: id, Label: "Fake sandbox " + id, Remote: true, Exec: true, Upload: true, NetNone: true,
		NetReadBack: true, IsoReadBack: true, Connected: true, Minutes: 15,
	}
}

func TestBoxEligibleRowByCapability(t *testing.T) {
	cases := []struct {
		name string
		edit func(*BoxRowFacts)
		ok   bool
		code string
		want string
	}{
		{"fit", func(*BoxRowFacts) {}, true, "", ""},
		{"local row", func(f *BoxRowFacts) { f.Remote = false }, false, BoxRefusalRowIneligible, "on this machine"},
		{"no exec", func(f *BoxRowFacts) { f.Exec = false }, false, BoxRefusalRowIneligible, "run a command"},
		{"no upload", func(f *BoxRowFacts) { f.Upload = false }, false, BoxRefusalRowIneligible, "write files"},
		{"no none network", func(f *BoxRowFacts) { f.NetNone = false }, false, BoxRefusalRowIneligible, "no network"},
		{"no network read back", func(f *BoxRowFacts) { f.NetReadBack = false }, false, BoxRefusalRowIneligible, "network a box really got"},
		{"no isolation read back", func(f *BoxRowFacts) { f.IsoReadBack = false }, false, BoxRefusalRowIneligible, "isolation a box really got"},
		{"not connected", func(f *BoxRowFacts) { f.Connected = false }, false, BoxRefusalNotConnected, "not connected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fitRow("any-name")
			tc.edit(&f)
			ok, code, why := BoxEligibleRow(f)
			if ok != tc.ok || code != tc.code || !strings.Contains(why, tc.want) {
				t.Fatalf("got ok=%v code=%q why=%q, want ok=%v code=%q containing %q", ok, code, why, tc.ok, tc.code, tc.want)
			}
		})
	}
}

func TestBoxPickRow(t *testing.T) {
	blind := fitRow("blind")
	blind.NetReadBack = false
	t.Run("a fake row with the capabilities is picked, whatever it is called", func(t *testing.T) {
		got, g := BoxPickRow([]BoxRowFacts{fitRow("zz-fake"), blind}, "")
		if !g.OK || got.ID != "zz-fake" {
			t.Fatalf("got %+v %+v", got, g)
		}
	})
	t.Run("a named row that lacks a capability is refused with its reason", func(t *testing.T) {
		_, g := BoxPickRow([]BoxRowFacts{fitRow("zz-fake"), blind}, "blind")
		if g.OK || g.Code != BoxRefusalRowIneligible || !strings.Contains(g.Reason, "network a box really got") {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("only an ineligible connected row says why", func(t *testing.T) {
		_, g := BoxPickRow([]BoxRowFacts{blind}, "")
		if g.OK || !strings.Contains(g.Reason, "network a box really got") {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("no row at all", func(t *testing.T) {
		_, g := BoxPickRow(nil, "")
		if g.OK || g.Code != BoxRefusalNoRow {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("several rows ask the person to choose", func(t *testing.T) {
		_, g := BoxPickRow([]BoxRowFacts{fitRow("a"), fitRow("b")}, "")
		if g.OK || g.Code != BoxRefusalSeveralRows {
			t.Fatalf("got %+v", g)
		}
	})
	t.Run("an unknown named row", func(t *testing.T) {
		_, g := BoxPickRow([]BoxRowFacts{fitRow("a")}, "nope")
		if g.OK || g.Code != BoxRefusalUnknownRow {
			t.Fatalf("got %+v", g)
		}
	})
}

func TestBoxJudgePosture(t *testing.T) {
	none := BoxPostureAsk{Net: BoxNetNone, MinIsoRank: 3}
	ltd := BoxPostureAsk{Net: BoxNetLimited, AllowHosts: []string{"a.example"}, MinIsoRank: 3}
	cases := []struct {
		name string
		ask  BoxPostureAsk
		got  BoxPostureGot
		ok   bool
		code string
	}{
		{"none and as isolated as asked", none, BoxPostureGot{Net: BoxNetNone, IsoRank: 3, IsoKnown: true}, true, ""},
		{"stronger isolation is fine", none, BoxPostureGot{Net: BoxNetNone, IsoRank: 4, IsoKnown: true}, true, ""},
		{"a wider tier", none, BoxPostureGot{Net: BoxNetOpen, IsoRank: 4, IsoKnown: true}, false, BoxRefusalPostureNetwork},
		{"limited when none was asked", none, BoxPostureGot{Net: BoxNetLimited, Hosts: []string{"a.example"}, HostsKnown: true, IsoRank: 4, IsoKnown: true}, false, BoxRefusalPostureNetwork},
		{"weaker isolation", none, BoxPostureGot{Net: BoxNetNone, IsoRank: 2, IsoKnown: true}, false, BoxRefusalPostureIso},
		{"network not reported", none, BoxPostureGot{IsoRank: 4, IsoKnown: true}, false, BoxRefusalPostureUnknown},
		{"isolation not reported", none, BoxPostureGot{Net: BoxNetNone}, false, BoxRefusalPostureUnknown},
		{"unknown isolation rank", none, BoxPostureGot{Net: BoxNetNone, IsoRank: -1, IsoKnown: true}, false, BoxRefusalPostureUnknown},
		{"limited with the asked host", ltd, BoxPostureGot{Net: BoxNetLimited, Hosts: []string{"A.example"}, HostsKnown: true, IsoRank: 3, IsoKnown: true}, true, ""},
		{"an extra host", ltd, BoxPostureGot{Net: BoxNetLimited, Hosts: []string{"a.example", "evil.example"}, HostsKnown: true, IsoRank: 3, IsoKnown: true}, false, BoxRefusalPostureHosts},
		{"limited with hosts not reported", ltd, BoxPostureGot{Net: BoxNetLimited, IsoRank: 3, IsoKnown: true}, false, BoxRefusalPostureUnknown},
		{"narrower than limited is fine", ltd, BoxPostureGot{Net: BoxNetNone, IsoRank: 3, IsoKnown: true}, true, ""},
		{"an unknown ask never passes", BoxPostureAsk{}, BoxPostureGot{Net: BoxNetNone, IsoRank: 3, IsoKnown: true}, false, BoxRefusalPostureUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := BoxJudgePosture(tc.ask, tc.got)
			if v.OK != tc.ok || v.Code != tc.code {
				t.Fatalf("got %+v, want ok=%v code=%q", v, tc.ok, tc.code)
			}
			if !v.OK && v.Reason == "" {
				t.Fatal("a refusal carries a reason")
			}
		})
	}
}

func boxFacts() BoxFacts {
	return BoxFacts{
		Rows: []BoxRowFacts{fitRow("zz-fake")}, ProjectOnDisk: true,
		Engines:  map[BoxStep]BoxEngineFact{BoxSAST: {Available: true}},
		ScopeKey: "scope-1", MinIsoRank: 4,
	}
}

func TestBoxEligibleGate(t *testing.T) {
	good := BoxRequest{Consent: true, Confirm: "scope-1"}
	cases := []struct {
		name   string
		edit   func(*BoxFacts, *BoxRequest)
		launch bool
		rule   string
		code   string
	}{
		{"plan needs no consent", func(_ *BoxFacts, r *BoxRequest) { r.Consent, r.Confirm = false, "" }, false, "", ""},
		{"launch with consent and the scope", func(*BoxFacts, *BoxRequest) {}, true, "", ""},
		{"launch without consent", func(_ *BoxFacts, r *BoxRequest) { r.Consent = false }, true, "B9", BoxRefusalNeedsConsent},
		{"launch with a stale scope", func(_ *BoxFacts, r *BoxRequest) { r.Confirm = "old" }, true, "B10", BoxRefusalStaleScope},
		{"a bad step", func(_ *BoxFacts, r *BoxRequest) { r.Steps = []string{"bogus"} }, true, "B1", BoxRefusalBadStep},
		{"a bad subdir", func(_ *BoxFacts, r *BoxRequest) { r.Subdir = "../x" }, true, "B1", BoxRefusalBadSubdir},
		{"no project", func(f *BoxFacts, _ *BoxRequest) { f.ProjectOnDisk = false }, true, "B3", BoxRefusalNoProject},
		{"another run", func(f *BoxFacts, _ *BoxRequest) { f.RunInProgress = true }, true, "B4", BoxRefusalRunInProgress},
		{"upload refused", func(f *BoxFacts, _ *BoxRequest) { f.ManifestRefused = "too big" }, true, "B5", BoxRefusalUpload},
		{"no engine for the only step", func(f *BoxFacts, r *BoxRequest) {
			f.Engines = nil
			r.Steps = []string{"sast"}
		}, true, "B6", BoxRefusalNoSteps},
		{"memory too small", func(f *BoxFacts, _ *BoxRequest) { f.Rows[0].MemoryMiB = 512 }, true, "B7", BoxRefusalMemory},
		{"daily limit", func(f *BoxFacts, _ *BoxRequest) { f.Rows[0].LimitRefused = "daily cap reached" }, true, "B8", BoxRefusalDailyCap},
		{"the sandbox lacks a capability", func(f *BoxFacts, _ *BoxRequest) { f.Rows[0].IsoReadBack = false }, true, "B2", BoxRefusalRowIneligible},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, req := boxFacts(), good
			tc.edit(&f, &req)
			g := BoxEligible(f, req, tc.launch)
			if tc.rule == "" {
				if !g.OK || g.Row.ID != "zz-fake" || !g.Box || g.Minutes != 15 || g.Ask.Net != BoxNetNone || g.Ask.MinIsoRank != 4 || len(g.Ask.AllowHosts) != 0 {
					t.Fatalf("got %+v", g)
				}
				return
			}
			if g.OK || g.Rule != tc.rule || g.Code != tc.code || g.Reason == "" {
				t.Fatalf("got %+v, want rule %s code %s", g, tc.rule, tc.code)
			}
		})
	}
}

func TestBoxEligibleSkipsAStepWithoutItsEngine(t *testing.T) {
	f := boxFacts()
	f.Engines = map[BoxStep]BoxEngineFact{BoxSAST: {Code: "not_installed", Reason: "Opengrep is not installed."}}
	g := BoxEligible(f, BoxRequest{}, false)
	if !g.OK || len(g.Run) != 1 || g.Run[0] != BoxSecrets || len(g.Skipped) != 1 || g.Skipped[0].Step != BoxSAST || g.Skipped[0].Code != "not_installed" {
		t.Fatalf("got %+v", g)
	}
	if g.Box {
		t.Fatal("no box is made when no step needs one")
	}
}

func TestBoxNormalizeOrdersAndDefaults(t *testing.T) {
	req, bad := BoxNormalize(BoxRequest{Steps: []string{"secrets", "sast"}, Subdir: " a//b/./c "})
	if bad != "" || strings.Join(req.Steps, ",") != "sast,secrets" || req.Subdir != "a/b/c" {
		t.Fatalf("got %+v %q", req, bad)
	}
	req, _ = BoxNormalize(BoxRequest{})
	if strings.Join(req.Steps, ",") != "sast,secrets" {
		t.Fatalf("defaults: %+v", req)
	}
}

func TestBoxCleanSubdir(t *testing.T) {
	for in, want := range map[string]string{"": "", ".": "", "a/b": "a/b", "a\\b": "a/b", "./a": "a"} {
		if got, ok := BoxCleanSubdir(in); !ok || got != want {
			t.Errorf("%q: got %q %v want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"/abs", "a/../b", ".git", "a/.git/x", "a\x00b", strings.Repeat("a", BoxMaxSubdir+1)} {
		if _, ok := BoxCleanSubdir(in); ok {
			t.Errorf("%q should be refused", in)
		}
	}
}

func TestBoxKindIsOfferedAsADaemonRunKind(t *testing.T) {
	k, ok := KindByID(string(BoxAssessment))
	if !ok || !k.Box() || !k.DaemonRun() || k.Runner() || !k.HasSARIF() || k.SARIFSource != SARIFDaemonFile {
		t.Fatalf("got %+v", k)
	}
	if strings.Contains(strings.ToLower(k.Summary+k.Note+strings.Join(k.BoundaryLines(), " ")), "sandhold") {
		t.Fatal("the kind's words name no backend")
	}
	if _, err := BuildPrompt(PromptInput{Kind: BoxAssessment, RunID: "3fa9c2d17b0e4a56"}); err == nil {
		t.Fatal("a box kind has no prompt")
	}
}

func TestBoxConsentWordsSayWhatLeavesToWhomAndWhenItIsDeleted(t *testing.T) {
	f := boxFacts()
	f.ManifestCount, f.ManifestBytes, f.ManifestExcl = 12, 4096, 3
	g := BoxEligible(f, BoxRequest{}, false)
	if !g.OK {
		t.Fatalf("%+v", g)
	}
	text := strings.Join(BoxConsentLines(g, f, "demo"), "\n")
	for _, want := range []string{"leaves this machine", "Fake sandbox zz-fake", "12 files", "3 files left out", "no network", "read back", "deleted when the run ends", "leftovers"} {
		if !strings.Contains(text, want) {
			t.Errorf("the consent text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "—") || strings.Contains(strings.ToLower(text), "sandhold") {
		t.Fatalf("no em-dash and no backend name: %s", text)
	}
	held := BoxHeldCard(BoxHeldInput{Gate: g, Facts: f, Project: "demo"})
	if !strings.Contains(held.What, "Fake sandbox zz-fake") || len(held.Rows) < 4 || !held.Rows[1].Check {
		t.Fatalf("%+v", held)
	}
	refused := BoxHeldCard(BoxHeldInput{Gate: BoxGate{Reason: "no"}})
	if len(refused.Rows) != 2 || !refused.Rows[1].Check || !strings.Contains(refused.Rows[1].Value, "refused") {
		t.Fatalf("%+v", refused)
	}
	for _, why := range []string{"", StopCancelled, StopDaemonStopped, BoxStopBoxFailed, BoxStopPostureRefused} {
		if BoxStopWords(why) == "" {
			t.Errorf("no words for %q", why)
		}
	}
}
