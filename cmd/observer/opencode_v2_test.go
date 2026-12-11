package main

import (
	"io"
	"slices"
	"strings"
	"testing"
)

func TestOpencodeMajor(t *testing.T) {
	for in, want := range map[string]int{"opencode v2.4.3\n": 2, "1.19.6\n": 1, "": 0, "garbage": 0} {
		if got := opencodeMajor(in); got != want {
			t.Errorf("opencodeMajor(%q) = %d, want %d", in, got, want)
		}
	}
}

// TestOpencodeV2Args: OpenCode 2's interface refuses --model, so it leaves
// the argv for the config content; every launch gets --standalone unless it
// names a server; `run` keeps its own -m; other verbs are untouched.
func TestOpencodeV2Args(t *testing.T) {
	cases := []struct {
		in        []string
		want      []string
		wantModel string
	}{
		{nil, []string{"--standalone"}, ""},
		{[]string{"--model", "opencode/big-pickle"}, []string{"--standalone"}, "opencode/big-pickle"},
		{[]string{"-m", "x/y", "--session", "ses_1"}, []string{"--standalone", "--session", "ses_1"}, "x/y"},
		{[]string{"--model=x/y", "/proj"}, []string{"--standalone", "/proj"}, "x/y"},
		{[]string{"run", "-m", "x/y", "hi"}, []string{"--standalone", "run", "-m", "x/y", "hi"}, ""},
		{[]string{"--server", "http://h", "--model", "a/b"}, []string{"--server", "http://h"}, "a/b"},
		{[]string{"--standalone"}, []string{"--standalone"}, ""},
		{[]string{"auth", "login"}, []string{"auth", "login"}, ""},
		{[]string{"models"}, []string{"models"}, ""},
	}
	for _, tc := range cases {
		got, model := opencodeV2Args(tc.in)
		if !slices.Equal(got, tc.want) || model != tc.wantModel {
			t.Errorf("opencodeV2Args(%q) = %q, %q; want %q, %q", tc.in, got, model, tc.want, tc.wantModel)
		}
	}
}

// TestOpencodeWithModel: the model joins the launcher's own config content,
// or makes one; a caller's exported value is never changed.
func TestOpencodeWithModel(t *testing.T) {
	cases := []struct {
		name        string
		env         []string
		launcherSet bool
		wantOK      bool
		wantHas     []string
	}{
		{"none set", []string{"PATH=/bin"}, false, true, []string{`"model":"a/b"`}},
		{"launcher route kept", []string{`OPENCODE_CONFIG_CONTENT={"provider":{"opencode":{}}}`}, true, true, []string{`"model":"a/b"`, `"provider"`}},
		{"caller value untouched", []string{`OPENCODE_CONFIG_CONTENT={"x":1}`}, false, false, []string{`{"x":1}`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, ok := opencodeWithModel(tc.env, "a/b", tc.launcherSet)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v", ok)
			}
			v, _ := lookupEnvValue(out, "OPENCODE_CONFIG_CONTENT")
			for _, w := range tc.wantHas {
				if !strings.Contains(v, w) {
					t.Errorf("content %q lacks %q", v, w)
				}
			}
		})
	}
}

// TestOpencodeAdaptV1Unchanged: OpenCode 1 keeps its argv and env.
func TestOpencodeAdaptV1Unchanged(t *testing.T) {
	old := opencodeVersionOf
	t.Cleanup(func() { opencodeVersionOf = old })
	opencodeVersionOf = func(string) string { return "1.19.6\n" }
	args, env := opencodeAdaptV2("opencode", []string{"--model", "a/b"}, []string{"PATH=/bin"}, false, io.Discard)
	if !slices.Equal(args, []string{"--model", "a/b"}) || len(env) != 1 {
		t.Errorf("v1 changed: %q %q", args, env)
	}
	opencodeVersionOf = func(string) string { return "opencode v2.4.3\n" }
	args, env = opencodeAdaptV2("opencode", []string{"--model", "a/b"}, []string{"PATH=/bin"}, false, io.Discard)
	if !slices.Equal(args, []string{"--standalone"}) || !strings.Contains(strings.Join(env, " "), `"model":"a/b"`) {
		t.Errorf("v2: %q %q", args, env)
	}
}
