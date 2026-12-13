package invariant

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// sigstore_retry_test.go pins v1.49.2 D2-12: every keyless cosign sign,
// attest and sign-blob a workflow runs goes through
// scripts/ci/sigstore-retry.sh, so a Rekor outage of a few minutes is
// retried with backoff inside the step and a longer one fails the step
// loudly instead of leaving an image or a bundle published unsigned.

// sigstoreRetryScript is the wrapper, relative to the repository root.
const sigstoreRetryScript = "scripts/ci/sigstore-retry.sh"

// sigstoreSigningRe finds a cosign command that writes to the transparency
// log. verify, save, initialize and version are read-only and stay bare.
var sigstoreSigningRe = regexp.MustCompile(`\bcosign\s+(sign|sign-blob|attest|attest-blob)\b`)

// sigstoreWrapped is the spelling a signing call takes in a job that checks
// out the workflow's own commit at the workspace root.
const sigstoreWrapped = "bash " + sigstoreRetryScript + " "

// sigstoreSideDir is where a job that checks out another commit at the
// workspace root (demo-org-images.yml builds a requested ref, which may
// predate the wrapper) checks out the workflow's own commit to take the
// wrapper from (review S2), and sigstoreWrappedSide the spelling a signing
// call takes there.
const (
	sigstoreSideDir     = ".workflow-ref"
	sigstoreWrappedSide = "bash " + sigstoreSideDir + "/" + sigstoreRetryScript + " "
	sigstoreOwnCommit   = "${{ github.workflow_sha }}"
)

// sigstoreStep and sigstoreJob are the parts of a workflow this test reads.
type sigstoreStep struct {
	Name             string         `yaml:"name"`
	Uses             string         `yaml:"uses"`
	Run              string         `yaml:"run"`
	WorkingDirectory string         `yaml:"working-directory"`
	With             map[string]any `yaml:"with"`
}

type sigstoreJob struct {
	Defaults struct {
		Run struct {
			WorkingDirectory string `yaml:"working-directory"`
		} `yaml:"run"`
	} `yaml:"defaults"`
	Steps []sigstoreStep `yaml:"steps"`
}

// TestEverySigstoreSigningCallRetries walks every workflow on this tree and
// refuses a bare cosign signing call, and a wrapped one the job cannot reach
// (no checkout of the repository at its root before it, or a working
// directory that moves the relative path). A job whose root checkout takes a
// ref: may build a commit older than the wrapper, so it must call the copy
// checked out from the workflow's own commit at sigstoreSideDir (review S2).
func TestEverySigstoreSigningCallRetries(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(sigstoreRetryScript))); err != nil {
		t.Fatalf("%s: %v", sigstoreRetryScript, err)
	}
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found (%v)", err)
	}
	// The workflows that sign must keep signing through the wrapper; a
	// rename that drops every call would otherwise pass this test silently.
	mustSign := map[string]bool{"npm-release.yml": true, "agent-access-images.yml": true, "demo-org-images.yml": true}
	wrapped := map[string]int{}
	for _, f := range files {
		base := filepath.Base(f)
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Jobs map[string]sigstoreJob `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s is not valid YAML: %v", base, err)
		}
		for name, job := range doc.Jobs {
			checkedOut, sideCheckedOut, otherRef := false, false, ""
			for _, step := range job.Steps {
				if strings.HasPrefix(step.Uses, "actions/checkout@") {
					p, _ := step.With["path"].(string)
					ref, _ := step.With["ref"].(string)
					switch {
					case p == "" || p == ".":
						checkedOut = true
						if ref != "" && ref != sigstoreOwnCommit && ref != "${{ github.sha }}" {
							otherRef = ref
						}
					case p == sigstoreSideDir && ref == sigstoreOwnCommit:
						sparse, _ := step.With["sparse-checkout"].(string)
						sideCheckedOut = sparse == "" || strings.Contains(sparse, sigstoreRetryScript)
					}
				}
				calls, first := 0, -1
				for _, line := range strings.Split(step.Run, "\n") {
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "echo ") {
						continue // a comment, or a recipe printed for a person
					}
					for _, m := range sigstoreSigningRe.FindAllStringIndex(line, -1) {
						switch before := line[:m[0]]; {
						case strings.HasSuffix(before, sigstoreWrappedSide):
							if !sideCheckedOut {
								t.Errorf("%s job %s step %q calls %s before a checkout of %s at %s takes the wrapper there", base, name, step.Name, sigstoreWrappedSide, sigstoreOwnCommit, sigstoreSideDir)
							}
						case strings.HasSuffix(before, sigstoreWrapped):
							if !checkedOut {
								t.Errorf("%s job %s step %q calls %s before the repository is checked out at the workspace root", base, name, step.Name, sigstoreRetryScript)
							}
							if otherRef != "" {
								t.Errorf("%s job %s step %q calls %s from the checkout of %s, which may predate it: take it from %s at %s (review S2)", base, name, step.Name, sigstoreRetryScript, otherRef, sigstoreOwnCommit, sigstoreSideDir)
							}
						default:
							t.Errorf("%s job %s step %q runs %q without %s: a Rekor outage would fail it at once (D2-12)",
								base, name, step.Name, trimmed, sigstoreRetryScript)
							continue
						}
						if first < 0 {
							first = strings.Index(step.Run, line)
						}
						calls++
					}
				}
				if calls == 0 {
					continue
				}
				wrapped[base] += calls
				if step.WorkingDirectory != "" || job.Defaults.Run.WorkingDirectory != "" {
					t.Errorf("%s job %s step %q runs in another directory, so the relative %s does not resolve", base, name, step.Name, sigstoreRetryScript)
				}
				head := step.Run[:first]
				for _, line := range strings.Split(head, "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "cd ") {
						t.Errorf("%s job %s step %q changes directory before calling %s", base, name, step.Name, sigstoreRetryScript)
					}
				}
			}
		}
	}
	for base := range mustSign {
		if _, err := os.Stat(filepath.Join(root, ".github", "workflows", base)); err != nil {
			continue // a private-only workflow, absent on the public tree
		}
		if wrapped[base] == 0 {
			t.Errorf("%s signs nothing through %s; this test expects its cosign calls there", base, sigstoreRetryScript)
		}
	}
}

// TestSigstoreRetryScript runs the wrapper against a stub cosign.
func TestSigstoreRetryScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the wrapper and the stub are bash; run on Linux or WSL")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not available")
	}
	root := repoRoot(t)
	script := filepath.Join(root, filepath.FromSlash(sigstoreRetryScript))

	run := func(t *testing.T, failTimes, failCode int, waits *string, args ...string) (out string, code int, calls []string) {
		t.Helper()
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		if err := os.Mkdir(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		stub := `#!/usr/bin/env bash
n=$(( $(cat "$STUB_DIR/count" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$STUB_DIR/count"
{ printf 'call'; for a in "$@"; do printf ' [%s]' "$a"; done; echo; } >> "$STUB_DIR/calls"
if [ "$n" -le "$STUB_FAIL_TIMES" ]; then
  echo "Error: signing: rekor: giving up after 4 attempt(s)" >&2
  exit "$STUB_FAIL_CODE"
fi
echo "signed"
`
		if err := os.WriteFile(filepath.Join(bin, "cosign"), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
		env := []string{
			"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
			"STUB_DIR=" + dir,
			"STUB_FAIL_TIMES=" + strconv.Itoa(failTimes),
			"STUB_FAIL_CODE=" + strconv.Itoa(failCode),
		}
		if waits != nil {
			env = append(env, "SIGSTORE_RETRY_WAITS="+*waits)
		}
		cmd := exec.Command("bash", append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), env...)
		b, err := cmd.CombinedOutput()
		out, code = string(b), 0
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("run %s %v: %v\n%s", script, args, err, b)
			}
			code = ee.ExitCode()
		}
		if b, err := os.ReadFile(filepath.Join(dir, "calls")); err == nil {
			calls = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		}
		return out, code, calls
	}
	zero := "0 0 0 0"

	t.Run("first_try", func(t *testing.T) {
		out, code, calls := run(t, 0, 1, &zero, "cosign", "sign", "--yes", "reg/img@sha256:abc")
		if code != 0 || len(calls) != 1 || strings.Contains(out, "::warning::") || strings.Contains(out, "::notice::") {
			t.Errorf("code=%d calls=%q out=%q, want one quiet attempt", code, calls, out)
		}
		if calls[0] != "call [sign] [--yes] [reg/img@sha256:abc]" {
			t.Errorf("cosign got %q, want the arguments verbatim", calls[0])
		}
	})

	t.Run("outage_then_success", func(t *testing.T) {
		out, code, calls := run(t, 2, 1, &zero, "cosign", "attest", "--yes", "--type", "spdxjson", "--predicate", "sbom/a b.json", "REF")
		if code != 0 || len(calls) != 3 {
			t.Fatalf("code=%d calls=%d, want success on the third attempt\n%s", code, len(calls), out)
		}
		if strings.Count(out, "::warning::cosign attest failed") != 2 || !strings.Contains(out, "::notice::cosign attest succeeded on attempt 3") {
			t.Errorf("want two warnings and a notice, got:\n%s", out)
		}
		for _, c := range calls {
			if c != "call [attest] [--yes] [--type] [spdxjson] [--predicate] [sbom/a b.json] [REF]" {
				t.Errorf("attempt ran %q; every attempt must be the same command", c)
			}
		}
	})

	t.Run("outage_outlasts_the_waits", func(t *testing.T) {
		two := "0 0"
		out, code, calls := run(t, 99, 7, &two, "cosign", "sign-blob", "--yes", "--bundle", "x.sigstore.json", "x.tar.gz")
		if code != 7 {
			t.Errorf("exit %d, want the last attempt's status 7 so the step fails", code)
		}
		if len(calls) != 3 {
			t.Errorf("%d attempts, want 3 (one per wait plus the first)", len(calls))
		}
		if !strings.Contains(out, "::error::cosign sign-blob failed 3 time(s), last exit 7") {
			t.Errorf("no ::error:: annotation naming the give-up:\n%s", out)
		}
	})

	t.Run("no_waits_is_one_attempt", func(t *testing.T) {
		none := ""
		_, code, calls := run(t, 99, 3, &none, "cosign", "sign", "--yes", "REF")
		if code != 3 || len(calls) != 1 {
			t.Errorf("code=%d calls=%d, want one attempt and its status", code, len(calls))
		}
	})

	t.Run("bad_wait_refused_before_signing", func(t *testing.T) {
		bad := "30 soon"
		out, code, calls := run(t, 0, 1, &bad, "cosign", "sign", "--yes", "REF")
		if code != 2 || len(calls) != 0 || !strings.Contains(out, "soon is not a number of seconds") {
			t.Errorf("code=%d calls=%d out=%q, want a refusal before any attempt", code, len(calls), out)
		}
	})

	t.Run("every_signing_verb_the_workflow_check_names", func(t *testing.T) {
		// Review NIT 4: sigstoreSigningRe requires a wrapped call for each of
		// its verbs, so the wrapper must run each of them.
		verbs := regexp.MustCompile(`\(([a-z|-]+)\)`).FindStringSubmatch(sigstoreSigningRe.String())
		if verbs == nil {
			t.Fatalf("cannot read the verbs of %s", sigstoreSigningRe)
		}
		for _, verb := range strings.Split(verbs[1], "|") {
			_, code, calls := run(t, 0, 1, &zero, "cosign", verb, "--yes", "REF")
			if code != 0 || len(calls) != 1 {
				t.Errorf("cosign %s: code=%d calls=%d, want one attempt run", verb, code, len(calls))
			}
		}
	})

	t.Run("signing_verbs_only", func(t *testing.T) {
		for _, args := range [][]string{
			{"cosign", "verify", "REF"},
			{"cosign", "save", "--dir", "d", "REF"},
			{"npm", "publish"},
			{"cosign"},
			{},
		} {
			_, code, calls := run(t, 0, 1, &zero, args...)
			if code != 2 || len(calls) != 0 {
				t.Errorf("%q: code=%d calls=%d, want a usage refusal", args, code, len(calls))
			}
		}
	})

	t.Run("default_waits_bounded", func(t *testing.T) {
		raw, err := os.ReadFile(script)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`SIGSTORE_RETRY_WAITS-([0-9 ]+)\}`).FindSubmatch(raw)
		if m == nil {
			t.Fatal("no default SIGSTORE_RETRY_WAITS in the script")
		}
		sum, n := 0, 0
		for _, f := range strings.Fields(string(m[1])) {
			v, _ := strconv.Atoi(f)
			sum += v
			n++
		}
		// Long enough to ride out a short Rekor outage, short enough that a
		// long one stops the step within a quarter of an hour.
		if n < 2 || sum < 120 || sum > 900 {
			t.Errorf("default waits %q: %d retries over %ds, want at least 2 over 120s to 900s", m[1], n, sum)
		}
	})
}
