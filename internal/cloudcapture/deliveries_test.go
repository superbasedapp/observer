package cloudcapture

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/claudeplugin"
	"github.com/marmutapp/superbased-observer/internal/cloudsession"

	"github.com/marmutapp/superbased-observer/internal/shiptoken"
)

func testToken(t *testing.T) string {
	t.Helper()
	m, err := shiptoken.GenerateKind(bytes.NewReader(bytes.Repeat([]byte{7}, 64)), shiptoken.KindCloudCapture)
	if err != nil {
		t.Fatal(err)
	}
	return m.Token
}

const testSHA = "0123456789abcdef0123456789abcdef01234567"

// TestRenderClaudePluginWithoutOTel pins the claude_plugin row's text
// byte-for-byte with the OTel toggle off (the default, CCP-Q4).
func TestRenderClaudePluginWithoutOTel(t *testing.T) {
	tok := testToken(t)
	got, err := Render(Input{Delivery: "claude-plugin", OrgURL: "https://Acme.superbased.app/", Token: tok, Share: shiptoken.PostureFullContent, MarketplaceSHA: testSHA})
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "extraKnownMarketplaces": {
    "superbased": {
      "source": {
        "source": "github",
        "repo": "superbasedapp/plugins",
        "ref": "` + testSHA + `"
      }
    }
  },
  "enabledPlugins": {
    "superbased@superbased": true
  },
  "env": {
    "SBO_CLOUD_SESSION_DESTINATION": "org",
    "SBO_CLOUD_SESSION_URL": "https://acme.superbased.app",
    "SBO_CLOUD_SESSION_TOKEN": "` + tok + `",
    "SBO_CLOUD_SESSION_SHARE": "full_content"
  }
}
`
	if got.Text != want {
		t.Fatalf("text =\n%s\nwant\n%s", got.Text, want)
	}
	if got.OTel || got.Placeholder || !got.Pinned || got.AllowedHost != "acme.superbased.app" || got.Delivery != shiptoken.DeliveryClaudePlugin {
		t.Fatalf("rendered = %+v", got)
	}
	if strings.Contains(got.Text, "OTEL_") || strings.Contains(got.Text, "CLAUDE_CODE_ENABLE_TELEMETRY") {
		t.Fatal("OTel variables present with the toggle off")
	}
	if len(got.Env) != 4 || !got.Env[2].Secret || got.Env[2].Name != EnvToken {
		t.Fatalf("env = %+v", got.Env)
	}
}

// TestRenderClaudePluginWithOTel pins the four OTel loopback variables the
// toggle adds, after the destination variables.
func TestRenderClaudePluginWithOTel(t *testing.T) {
	got, err := Render(Input{Delivery: shiptoken.DeliveryClaudePlugin, OrgURL: "https://acme.superbased.app", OTel: true, MarketplaceSHA: testSHA})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(got.Text), &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	want := map[string]string{
		"SBO_CLOUD_SESSION_DESTINATION": "org",
		"SBO_CLOUD_SESSION_URL":         "https://acme.superbased.app",
		"SBO_CLOUD_SESSION_TOKEN":       TokenPlaceholder,
		"SBO_CLOUD_SESSION_SHARE":       "metadata_only",
		"CLAUDE_CODE_ENABLE_TELEMETRY":  "1",
		"OTEL_LOGS_EXPORTER":            "otlp",
		"OTEL_EXPORTER_OTLP_PROTOCOL":   "http/protobuf",
		"OTEL_EXPORTER_OTLP_ENDPOINT":   "http://127.0.0.1:4318",
	}
	if len(doc.Env) != len(want) {
		t.Fatalf("env = %v", doc.Env)
	}
	for k, v := range want {
		if doc.Env[k] != v {
			t.Fatalf("env[%s] = %q, want %q", k, doc.Env[k], v)
		}
	}
	names := []string{}
	for _, e := range got.Env {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "SBO_CLOUD_SESSION_DESTINATION,SBO_CLOUD_SESSION_URL,SBO_CLOUD_SESSION_TOKEN,SBO_CLOUD_SESSION_SHARE,CLAUDE_CODE_ENABLE_TELEMETRY,OTEL_LOGS_EXPORTER,OTEL_EXPORTER_OTLP_PROTOCOL,OTEL_EXPORTER_OTLP_ENDPOINT" {
		t.Fatalf("env order = %v", names)
	}
	if !got.OTel || !got.Placeholder || !strings.Contains(got.Text, `"SBO_CLOUD_SESSION_TOKEN": "<cloud capture token>"`) {
		t.Fatalf("rendered = %+v", got)
	}
}

// TestRenderRefusals is one row per refused input.
func TestRenderRefusals(t *testing.T) {
	ok := Input{Delivery: "claude_plugin", OrgURL: "https://acme.example"}
	for _, c := range []struct {
		name string
		edit func(*Input)
		want error
	}{
		{"unknown delivery", func(i *Input) { i.Delivery = "github_actions" }, ErrUnknownDelivery},
		{"no org url", func(i *Input) { i.OrgURL = "" }, ErrBadOrgURL},
		{"plain http to a public host", func(i *Input) { i.OrgURL = "http://acme.example" }, ErrBadOrgURL},
		{"a path", func(i *Input) { i.OrgURL = "https://acme.example/ingest" }, ErrBadOrgURL},
		{"credentials in the url", func(i *Input) { i.OrgURL = "https://u:p@acme.example" }, ErrBadOrgURL},
		{"a ship token, not a capture token", func(i *Input) {
			m, _ := shiptoken.Generate(bytes.NewReader(bytes.Repeat([]byte{1}, 64)))
			i.Token = m.Token
		}, ErrBadToken},
		{"a share outside the vocabulary", func(i *Input) { i.Share = "everything" }, ErrBadShare},
		{"a short sha", func(i *Input) { i.MarketplaceSHA = "abc" }, ErrBadSHA},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := ok
			c.edit(&in)
			if _, err := Render(in); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	if _, err := Render(Input{Delivery: "claude_plugin", OrgURL: "http://127.0.0.1:8443"}); err != nil {
		t.Fatalf("loopback http refused: %v", err)
	}
}

// TestUnpinnedSaysSo: a build with no marketplace pin renders no ref and a
// note that says so (CCPLUG-1).
func TestUnpinnedSaysSo(t *testing.T) {
	got, err := Render(Input{Delivery: "claude_plugin", OrgURL: "https://acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Pinned || strings.Contains(got.Text, `"ref"`) || strings.Contains(got.Text, `"sha"`) || !strings.Contains(strings.Join(got.Notes, " "), "Unpinned") {
		t.Fatalf("rendered = %+v", got)
	}
}

// TestEveryDeliveryHasARow: the shiptoken vocabulary and the delivery table
// agree one to one, so a new delivery cannot be minted for without a
// renderer.
func TestEveryDeliveryHasARow(t *testing.T) {
	vocab := shiptoken.Deliveries()
	if len(vocab) != len(deliveryRows) {
		t.Fatalf("vocabulary %v, rows %d", vocab, len(deliveryRows))
	}
	for i, d := range vocab {
		if deliveryRows[i].ID != d || deliveryRows[i].render == nil || deliveryRows[i].Title == "" {
			t.Fatalf("row %d = %+v, want %q", i, deliveryRows[i], d)
		}
	}
}

// TestMarketplaceIsTheExistingOne: the block names the EXISTING superbased
// marketplace and plugin (internal/claudeplugin owns the spellings; operator
// ruling L-432, one plugin), and pins it with `ref`, the only pin field
// Claude Code documents on a marketplace source.
func TestMarketplaceIsTheExistingOne(t *testing.T) {
	if MarketplaceRepo != claudeplugin.MarketplaceRepo || MarketplaceName != claudeplugin.Marketplace || PluginID != claudeplugin.EnabledKey {
		t.Errorf("marketplace %s/%s plugin %s, want %s/%s plugin %s", MarketplaceRepo, MarketplaceName, PluginID,
			claudeplugin.MarketplaceRepo, claudeplugin.Marketplace, claudeplugin.EnabledKey)
	}
	got, err := Render(Input{Delivery: "claude_plugin", OrgURL: "https://acme.example.test", MarketplaceSHA: testSHA})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Text, `"ref": "`+testSHA+`"`) || strings.Contains(got.Text, `"sha"`) {
		t.Errorf("pin not rendered as ref:\n%s", got.Text)
	}
}

// TestEnvNamesMatchTheFlush: the variables the block sets are the ones the
// plugin's flush reads (internal/cloudsession env.go owns them).
func TestEnvNamesMatchTheFlush(t *testing.T) {
	for _, c := range [][2]string{
		{EnvDestination, cloudsession.EnvDestination},
		{EnvURL, cloudsession.EnvURL},
		{EnvToken, cloudsession.EnvToken},
		{EnvShare, cloudsession.EnvShare},
		{DestinationOrg, string(cloudsession.DestOrg)},
	} {
		if c[0] != c[1] {
			t.Errorf("%q != %q", c[0], c[1])
		}
	}
}

// TestGuardToggle: the "Guard cloud sessions" toggle (lead ruling on
// finding B3) is off by default; only when on does the block set
// SBO_CLOUD_SESSION_GUARD=guard, with the note that names whose policy
// decides. The name is the plugin's own.
func TestGuardToggle(t *testing.T) {
	if EnvGuard != cloudsession.EnvGuard || GuardOn != "guard" {
		t.Fatalf("guard variable %s=%s, the plugin reads %s", EnvGuard, GuardOn, cloudsession.EnvGuard)
	}
	for _, otel := range []bool{false, true} {
		off, err := Render(Input{Delivery: "claude_plugin", OrgURL: "https://acme.example.test", OTel: otel})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(off.Text, EnvGuard) || off.Guard || strings.Contains(strings.Join(off.Notes, " "), "built-in guard") {
			t.Errorf("otel=%t: guard rendered with the toggle off:\n%s", otel, off.Text)
		}
		on, err := Render(Input{Delivery: "claude_plugin", OrgURL: "https://acme.example.test", OTel: otel, Guard: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(on.Text, `"`+EnvGuard+`": "guard"`) || !on.Guard || !strings.Contains(strings.Join(on.Notes, " "), "is not delivered to cloud VMs yet") {
			t.Errorf("otel=%t: guard missing with the toggle on:\n%s", otel, on.Text)
		}
	}
}

// TestOTelNoteWarnsLocalExport: the OTel toggle's note says it also
// redirects members' local export (finding C6).
func TestOTelNoteWarnsLocalExport(t *testing.T) {
	r, err := Render(Input{Delivery: "claude_plugin", OrgURL: "https://acme.example.test", OTel: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.Notes, " "), "LOCAL Claude Code telemetry export") {
		t.Errorf("notes %q", r.Notes)
	}
}

// TestGuardNoteIsHonest: the guard toggle's note says what a fresh cloud
// session really does: the VM observer's built-in guard is in observe mode
// (internal/config), so risky tool calls are recorded and not blocked, but
// its prompt guard still blocks a secret-shaped prompt, and the org's guard
// policy does not reach the VM (ledger CCPLUG-20).
func TestGuardNoteIsHonest(t *testing.T) {
	for _, want := range []string{"Off by default", "captured only", "observe", "secret are blocked", "recorded but not blocked", "enforce", "is not delivered to cloud VMs yet"} {
		if !strings.Contains(GuardNote, want) {
			t.Errorf("GuardNote lacks %q: %s", want, GuardNote)
		}
	}
	if strings.Contains(GuardNote, "blocks nothing") {
		t.Errorf("GuardNote claims the guard blocks nothing: %s", GuardNote)
	}
}
