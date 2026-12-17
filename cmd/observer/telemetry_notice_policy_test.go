//go:build !sbo_omit_telemetry

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cloudcontract"
	"github.com/marmutapp/superbased-observer/internal/telemetry/contract"
)

// telemetry_notice_policy_test.go pins the promise in section 13 of the
// Product Privacy Policy (version 5, v1.49.2 review R3-S1): "When a change
// affects what an installed version of the Software collects through usage
// telemetry (section 2.1), the Software shows its notice again and sends no
// usage telemetry until that notice is recorded."
//
// The mechanism is telemetryNoticeVersion: a new version makes every install
// show the notice again and send nothing until it is recorded (the gate's
// notice_pending row). This test ties three things to it:
//
//   - what the notice covers: the published contract's per-tier event lists
//     and field lists and the deep disclosure (golden/contract.json, which
//     the contract package's own tests hold equal to the code), and the
//     notice's "What is sent" paragraph for each tier. Changing either
//     without a new notice version fails.
//   - the policy version: each notice version is announced by its own policy
//     version, so a new notice version without a new policy version fails,
//     and so does a new policy version without a new notice version.
//   - the policy page: it states that version, section 13 still makes the
//     promise, and the change entry for that version says the notice is shown
//     again.
//
// A new notice version: bump telemetryNoticeVersion (and its record name),
// publish a policy version that describes the change, then add a row here
// with both and the digest the failure prints.

// telemetryNoticePin is one notice version: the policy version that announced
// it and the digest of what it covers (telemetryNoticeCoverage).
type telemetryNoticePin struct {
	notice int
	policy int
	covers string
}

// telemetryNoticePins has one row per notice version, oldest first. Rows
// before notice 4 were not recorded.
var telemetryNoticePins = []telemetryNoticePin{
	{notice: 4, policy: 5, covers: "0615dc6d47927e3f47d048b0ab39f11991250f386b5506d59d9c5cece0b4503e"},
}

// telemetryNoticeTiers are the tiers a person can choose, each with its own
// "What is sent" paragraph.
var telemetryNoticeTiers = []string{contract.TierBaseline, contract.TierEnrichment, contract.TierDeep, contract.TierError}

// telemetryNoticeCoverage is the text whose digest a pin records: the golden
// contract's tiers, fields and deep disclosure digest, then the notice's
// "What is sent" paragraph per tier, one sorted line each.
func telemetryNoticeCoverage(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "telemetry", "contract", "golden", "contract.json"))
	if err != nil {
		t.Fatalf("read the golden contract: %v", err)
	}
	var doc struct {
		Tiers                map[string][]string `json:"tiers"`
		Fields               map[string][]string `json:"fields"`
		DeepDisclosureDigest string              `json:"deep_disclosure_digest"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse the golden contract: %v", err)
	}
	if len(doc.Tiers) == 0 || len(doc.Fields) == 0 || doc.DeepDisclosureDigest == "" {
		t.Fatalf("the golden contract has no tiers, fields or deep disclosure digest")
	}
	if doc.DeepDisclosureDigest != contract.DeepDisclosureDigest() {
		t.Fatalf("golden deep disclosure digest %s, code %s", doc.DeepDisclosureDigest, contract.DeepDisclosureDigest())
	}
	var lines []string
	for tier, events := range doc.Tiers {
		events = slices.Clone(events)
		slices.Sort(events)
		lines = append(lines, "tier "+tier+": "+strings.Join(events, ","))
	}
	for event, fields := range doc.Fields {
		fields = slices.Clone(fields)
		slices.Sort(fields)
		lines = append(lines, "fields "+event+": "+strings.Join(fields, ","))
	}
	lines = append(lines, "deep disclosure: "+doc.DeepDisclosureDigest)
	slices.Sort(lines)
	for _, tier := range telemetryNoticeTiers {
		lines = append(lines, "sent "+tier+": "+telemetryNoticeSent(tier))
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestTelemetryNoticeFollowsWhatItCovers(t *testing.T) {
	for i := 1; i < len(telemetryNoticePins); i++ {
		prev, row := telemetryNoticePins[i-1], telemetryNoticePins[i]
		if row.notice <= prev.notice || row.policy <= prev.policy {
			t.Fatalf("pin %d (notice %d, policy %d) does not follow notice %d, policy %d: each notice version is announced by a new policy version",
				i, row.notice, row.policy, prev.notice, prev.policy)
		}
	}
	last := telemetryNoticePins[len(telemetryNoticePins)-1]
	if telemetryNoticeVersion != last.notice {
		t.Fatalf("telemetryNoticeVersion is %d, the last pin is notice %d: add a row for the new notice with the policy version that announces it (section 13)",
			telemetryNoticeVersion, last.notice)
	}
	policy, err := strconv.Atoi(cloudcontract.ProviderPosturePolicyVersion)
	if err != nil {
		t.Fatalf("cloudcontract.ProviderPosturePolicyVersion %q is not a number: %v", cloudcontract.ProviderPosturePolicyVersion, err)
	}
	if policy != last.policy {
		t.Fatalf("the policy is version %d, notice %d was announced in version %d: a new policy version comes with a new notice version, so installs show the notice again (section 13)",
			policy, last.notice, last.policy)
	}
	sum := sha256.Sum256([]byte(telemetryNoticeCoverage(t)))
	if got := hex.EncodeToString(sum[:]); got != last.covers {
		t.Fatalf("what notice %d covers changed (the contract's tiers, fields or deep disclosure, or a \"What is sent\" paragraph); digest %s, pinned %s.\n"+
			"Section 13 promises that such a change shows the notice again: bump telemetryNoticeVersion and the policy version, then add a row with this digest.",
			last.notice, got, last.covers)
	}
}

func TestTelemetryNoticePolicyPageKeepsThePromise(t *testing.T) {
	root := filepath.Join("..", "..", "website")
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		t.Skip("no website/ in this tree (it is private-only: scripts/release.sh PRIVATE_ONLY_PATHS)")
	}
	raw, err := os.ReadFile(filepath.Join(root, "pages-src", "privacy.html"))
	if err != nil {
		t.Fatalf("read the privacy page source: %v", err)
	}
	page := string(raw)
	last := telemetryNoticePins[len(telemetryNoticePins)-1]

	stated := regexp.MustCompile(`Policy version: (\d+) &middot;`).FindStringSubmatch(page)
	if stated == nil {
		t.Fatal("the privacy page states no \"Policy version: N\"")
	}
	if stated[1] != strconv.Itoa(last.policy) || stated[1] != cloudcontract.ProviderPosturePolicyVersion {
		t.Fatalf("the privacy page states version %s; cloudcontract says %s and notice %d was announced in %d",
			stated[1], cloudcontract.ProviderPosturePolicyVersion, last.notice, last.policy)
	}

	start := strings.Index(page, `<h2 id="changes">`)
	if start < 0 {
		t.Fatal("the privacy page has no section 13 (id \"changes\")")
	}
	section := page[start:]
	if end := strings.Index(section[1:], "<h2"); end >= 0 {
		section = section[:end+1]
	}
	promise := "When a change affects what an installed version of the Software collects through usage telemetry (section 2.1), " +
		"the Software shows its notice again and sends no usage telemetry until that notice is recorded."
	if !strings.Contains(section, promise) {
		t.Fatalf("section 13 no longer says %q; this test and telemetryNoticePins rest on it", promise)
	}
	entry := regexp.MustCompile(fmt.Sprintf(`<p><strong>[^<]*, version %d</strong>(.*?)</p>`, last.policy)).FindStringSubmatch(section)
	if entry == nil {
		t.Fatalf("section 13 has no change entry for version %d", last.policy)
	}
	if !strings.Contains(entry[1], "notice") {
		t.Fatalf("the version %d change entry does not say the notice is shown again: %s", last.policy, entry[1])
	}
}
