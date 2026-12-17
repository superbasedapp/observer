package seciac

import (
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secscan"
)

// TestUnparsedFilesRealLogs: the pinned engines' own log lines for a file
// they could not parse name that file and only that file. The Trivy cause
// text quotes the broken file; a field name planted inside it is never
// read as the path.
func TestUnparsedFilesRealLogs(t *testing.T) {
	t.Parallel()
	trivy := "2026-12-15T10:00:00Z\tINFO\t[misconfig] Misconfiguration scanning is enabled\n" +
		"2026-12-15T10:00:01Z\tERROR\t[terraform parser] Error parsing file\tmodule=\"root\" file_path=\"infra/broken.tf\" cause=\"infra/broken.tf:3,1-1: Unclosed configuration block; file_path=\\\"evil.tf\\\" \" err=\"x\"\n" +
		"2026-12-15T10:00:01Z\tERROR\t[terraform parser] Error parsing file\tmodule=\"root\" file_path=\"infra/broken.tf\" cause=\"again\"\n"
	files, more := UnparsedFiles(Trivy, []byte(trivy), "/w/p")
	if !slices.Equal(files, []string{"infra/broken.tf"}) || more != 0 {
		t.Fatalf("trivy: %v more %d", files, more)
	}
	kics := `{"level":"info","message":"Scanning with Keeping Infrastructure as Code Secure v2.2.0"}` + "\n" +
		`{"level":"error","error":"failed to parse: x","message":"failed to parse file content: /w/p/infra/broken.tf"}` + "\n"
	files, more = UnparsedFiles(KICS, []byte(kics), "/w/p")
	if !slices.Equal(files, []string{"infra/broken.tf"}) || more != 0 {
		t.Fatalf("kics: %v more %d", files, more)
	}
	// A path outside the project is still a file that was not checked.
	_, more = UnparsedFiles(KICS, []byte(`{"level":"error","message":"failed to parse file content: /etc/passwd"}`), "/w/p")
	if more != 1 {
		t.Fatalf("outside path: more %d", more)
	}
}

// TestUnparsedFileIsNeverClean: zero results plus one unparsed file is
// not a clean run, and the file is listed as not parsed.
func TestUnparsedFileIsNeverClean(t *testing.T) {
	t.Parallel()
	doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[]}},"results":[]}]}`
	res, why := ReadSARIFWith(Trivy, []byte(doc), secscan.Target{ProjectRoot: "/w/p", Scope: policy.FindingScopeManual}, "/w/p", secscan.EngineIdentity{Name: "trivy"}, true, nil, ReadOptions{Unparsed: []string{"infra/broken.tf"}})
	if why != "" || res.Coverage.Outcome == secscan.OutcomeClean {
		t.Fatalf("got %s %+v", why, res.Coverage)
	}
	if got := secscan.UnparsedPaths(res.Coverage); !slices.Equal(got, []string{"infra/broken.tf"}) {
		t.Fatalf("unparsed %v", got)
	}
	if r := secscan.ReasonWithUnparsed(res.Coverage.Reason, secscan.UnparsedPaths(res.Coverage)); !strings.Contains(r, "infra/broken.tf") {
		t.Fatalf("reason %q", r)
	}
}
