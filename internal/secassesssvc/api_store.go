package secassesssvc

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassessapi"
)

// The run record and result files of the API access test (lane A5). The test is
// the second Observer-run job: it shares the runner record (RunnerRecord.API holds
// what is its own), the single-flight registry, the owner and restart rules and
// delete-data with the LLM red team, and keeps three things of its own: the pen
// test file (assessment.json), the request log (probes.jsonl, the same shape the
// request helper writes) and a results file listing every check of every
// operation.

// SideAPIResults is the side file that lists every check of a run of the API
// access test (secassessapi.ResultsFile).
const SideAPIResults = "apitest.json"

// maxSideAPIResults is the cap of apitest.json: 500 operations, three checks each,
// about 700 bytes a row, with room.
const maxSideAPIResults = 4 << 20

// APIAccountRec is one account of a run as the record keeps it: the slot, the
// label the person gave, where its token was kept (a closed value, secassessapi.
// HomeKeychain or HomeFile, "" for a record made before it was recorded) and the
// words for that place. The token itself is never in the record.
type APIAccountRec struct {
	Slot  string `json:"slot"`
	Label string `json:"label"`
	Home  string `json:"home,omitempty"`
	Token string `json:"token"`
}

// APIInfo is what a run of the API access test records beside the runner phase.
type APIInfo struct {
	// Spec is the OpenAPI file's path in the project; Base the loopback address
	// sent to (origin and path prefix, nothing else).
	Spec string `json:"spec"`
	Base string `json:"base"`
	// Ops is how many operations the file lists.
	Ops int `json:"ops"`
	// Accounts holds labels only.
	Accounts []APIAccountRec `json:"accounts,omitempty"`
	// AllowChange is the person's tick for calls that change data.
	AllowChange bool `json:"allow_change,omitempty"`
	// Records maps an operation id to the id of a record the person named for it
	// (the same cleaned ids the run sent with). They are ids of the person's own test
	// records, never a token. They let the plan open filled in for "Run the test
	// again", and say which checks had the record they needed.
	Records map[string]string `json:"records,omitempty"`
	// MaxRequests is the limit the run was started under.
	MaxRequests int `json:"max_requests"`
	// Answered is how many requests got an answer; Found, Clear, NotChecked,
	// Skipped and NotApplicable count the checks by state once the run ended.
	Answered      int `json:"answered,omitempty"`
	Found         int `json:"found,omitempty"`
	Clear         int `json:"clear,omitempty"`
	NotChecked    int `json:"not_checked,omitempty"`
	Skipped       int `json:"skipped,omitempty"`
	NotApplicable int `json:"not_applicable,omitempty"`
}

// capAPI bounds the strings and lists of an API record.
func capAPI(a *APIInfo) *APIInfo {
	if a == nil {
		return nil
	}
	c := *a
	c.Spec, c.Base = clip(c.Spec, 300), clip(c.Base, 200)
	if len(c.Accounts) > 3 {
		c.Accounts = c.Accounts[:3]
	}
	c.Accounts = append([]APIAccountRec(nil), c.Accounts...)
	c.Records = capAPIRecords(c.Records)
	for i := range c.Accounts {
		x := &c.Accounts[i]
		x.Slot, x.Label = clip(x.Slot, 12), clip(x.Label, 40)
		x.Home = secassessapi.ValidHome(x.Home)
		x.Token = secassessapi.HomeWords(x.Home)
	}
	return &c
}

// WriteAPIFiles writes assessment.json, report.md and probes.jsonl of an API
// access test into the run folder under the project root (see WriteRunnerFiles:
// os.Root, O_EXCL, mode 0600, an earlier copy removed first). It returns the
// SHA-256 of assessment.json.
func WriteAPIFiles(projectRoot, runID string, assessment, report, log []byte) (string, error) {
	p := secassess.ResultPaths(runID)
	return writeRunFiles(projectRoot, runID, assessment, []runFile{{p.Model, assessment}, {p.Report, report}, {p.ProbeLog, log}})
}

// PutAPIResults stores the results file of a run.
func PutAPIResults(side *SideData, runID string, f secassessapi.ResultsFile) error {
	blob, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("secassesssvc.PutAPIResults: %w", err)
	}
	return side.Put(runID, SideAPIResults, blob)
}

// ReadAPIResults reads the results file of a run; ok is false when there is none
// or it cannot be read.
func ReadAPIResults(side *SideData, runID string) (secassessapi.ResultsFile, bool) {
	var f secassessapi.ResultsFile
	data, ok := side.Get(runID, SideAPIResults)
	if !ok {
		return f, false
	}
	if json.Unmarshal(data, &f) != nil || f.Version != secassessapi.ResultsVersion {
		return secassessapi.ResultsFile{}, false
	}
	return f, true
}

// RegularFileExists says a regular file (not a link, not a folder) is at rel
// under the project root. It reads nothing of the file: the API access test's
// plan offers the conventional OpenAPI names it finds this way.
func RegularFileExists(projectRoot, rel string) bool {
	if projectRoot == "" || rel == "" {
		return false
	}
	root, err := os.OpenRoot(projectRoot)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(rel)
	return err == nil && fi.Mode().IsRegular()
}

// apiRecordsMax bounds the record ids a run record keeps: the plan takes one per
// operation, and the file lists at most secassessapi.MaxOperations.
const apiRecordsMax = secassessapi.MaxOperations

// capAPIRecords bounds the record ids of an API record: a copy, at most
// apiRecordsMax of them, each key and id a clipped single line.
func capAPIRecords(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if len(out) >= apiRecordsMax {
			break
		}
		k, v = clip(k, 300), clip(v, 120)
		if k == "" || v == "" {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
