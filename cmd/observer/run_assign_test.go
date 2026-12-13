package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestRunPrefixEnv pins NODE-F12 follow-up 5 (v1.49.2 lane GUARD): `observer
// run` applies the command's leading assignment words as a shell does.
func TestRunPrefixEnv(t *testing.T) {
	base := []string{"A=1", "B=x"}
	cases := []struct {
		name     string
		argv     []string
		wantEnv  []string // appended to base, in order
		wantRest []string
		wantErr  string
	}{
		{"no assignment", []string{"git", "log"}, nil, []string{"git", "log"}, ""},
		{"set", []string{"C=2", "git", "log"}, []string{"C=2"}, []string{"git", "log"}, ""},
		{"append to a set name", []string{"B+=y", "cmd"}, []string{"B=xy"}, []string{"cmd"}, ""},
		{"append to an unset name", []string{"Z+=1", "cmd"}, []string{"Z=1"}, []string{"cmd"}, ""},
		{"append after a set in the same line", []string{"C=a", "C+=b", "cmd"}, []string{"C=a", "C=ab"}, []string{"cmd"}, ""},
		{"empty value", []string{"A=", "cmd"}, []string{"A="}, []string{"cmd"}, ""},
		{"value with =", []string{"A=b=c", "cmd"}, []string{"A=b=c"}, []string{"cmd"}, ""},
		{"subscripted is refused, the command runs", []string{"X[0]=1", "cmd"}, nil, []string{"cmd"}, "`X[0]': not a valid identifier"},
		{"subscripted append is refused", []string{"X[a=b]+=1", "cmd"}, nil, []string{"cmd"}, "`X[a=b]': not a valid identifier"},
		{"only assignments run nothing", []string{"X+=1"}, []string{"X=1"}, []string{}, ""},
		{"a word after the command is an argument", []string{"cmd", "C=2"}, nil, []string{"cmd", "C=2"}, ""},
		{"not a name: the command", []string{"1X=2", "cmd"}, nil, []string{"1X=2", "cmd"}, ""},
		{"a+b=1 is the command", []string{"a+b=1"}, nil, []string{"a+b=1"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			environ := slices.Clone(base)
			var stderr bytes.Buffer
			env, rest := runPrefixEnv(environ, tc.argv, &stderr)
			if !slices.Equal(environ, base) {
				t.Fatalf("the caller's environment was written: %v", environ)
			}
			want := append(slices.Clone(base), tc.wantEnv...)
			if !slices.Equal(env, want) {
				t.Errorf("env = %v, want %v", env, want)
			}
			if !slices.Equal(rest, tc.wantRest) && !(len(rest) == 0 && len(tc.wantRest) == 0) {
				t.Errorf("rest = %v, want %v", rest, tc.wantRest)
			}
			if tc.wantErr == "" && stderr.Len() > 0 || !strings.Contains(stderr.String(), tc.wantErr) {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.wantErr)
			}
		})
	}
}

// TestRunAppliesPrefixAssignments runs `observer run -- X+=... cmd`: the child
// sees the appended value, and a line of assignments alone exits 0 (it was
// 127: run looked for a binary named `X+=1`).
func TestRunAppliesPrefixAssignments(t *testing.T) {
	needSh(t)
	cfgPath, _ := writeRunConfig(t)
	t.Setenv("SBO_RUN_ASSIGN", "a")
	out := filepath.Join(t.TempDir(), "out")
	argv := []string{"SBO_RUN_ASSIGN+=b", "SBO_RUN_NEW=c", "sh", "-c", `printf '%s %s' "$SBO_RUN_ASSIGN" "$SBO_RUN_NEW" > "$0"`, out}
	if err := runRun(context.Background(), argv, runOptions{configPath: cfgPath, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, quiet: true}); err != nil {
		t.Fatalf("runRun: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "ab c" {
		t.Fatalf("child saw %q, want %q", got, "ab c")
	}
	if err := runRun(context.Background(), []string{"X+=1"}, runOptions{configPath: cfgPath, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, quiet: true}); err != nil {
		t.Fatalf("observer run -- X+=1: %v, want exit 0", err)
	}
}
