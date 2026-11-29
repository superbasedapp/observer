package dashboard

import (
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// TestConfigKeys_LLMRTAllowedHostsFromTheCard (review item 9): the Code security
// card's hosts editor writes through the one PUT /api/config/keys path, so a
// developer with only the dashboard can add a host of their own app (the
// "allowed_host" address class). A list the editor's check accepts is written and
// read back; one the configuration file's rules refuse never reaches the file.
func TestConfigKeys_LLMRTAllowedHostsFromTheCard(t *testing.T) {
	const key = "security.assessments.llmrt_allowed_hosts"
	hosts := []string{"gateway.example.org", "[2001:db8::1]:8443", "app-2.example.org:8443"}
	s, path := newSecretTestServer(t, keysCorpus)
	etag, _, _ := configGet(t, s)

	rr := putKeys(t, s, keysBody(etag, `{"key":"`+key+`","value":["gateway.example.org","[2001:db8::1]:8443","app-2.example.org:8443"],"was":[]}`), true)
	if rr.Code != http.StatusOK {
		t.Fatalf("a list the file accepts was refused: %d %s", rr.Code, rr.Body.String())
	}
	loaded, err := config.Load(config.LoadOptions{GlobalPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Security.Assessments.LLMRTAllowedHosts; !reflect.DeepEqual(got, hosts) {
		t.Fatalf("hosts read back = %v, want %v", got, hosts)
	}

	// A list the file would refuse never reaches it: a scheme, a space, and
	// seventeen entries.
	for name, value := range map[string]string{
		"a scheme":        `["https://gateway.example.org"]`,
		"a space":         `["gateway example.org"]`,
		"too many":        `["h0.example.org","h1.example.org","h2.example.org","h3.example.org","h4.example.org","h5.example.org","h6.example.org","h7.example.org","h8.example.org","h9.example.org","h10.example.org","h11.example.org","h12.example.org","h13.example.org","h14.example.org","h15.example.org","h16.example.org"]`,
		"an empty entry":  `["gateway.example.org",""]`,
		"an at sign":      `["user@gateway.example.org"]`,
		"a path and port": `["gateway.example.org:8443/x"]`,
	} {
		t.Run(name, func(t *testing.T) {
			before, _ := os.ReadFile(path)
			etag, _, _ := configGet(t, s)
			rr := putKeys(t, s, keysBody(etag, `{"key":"`+key+`","value":`+value+`}`), true)
			if rr.Code != http.StatusBadRequest {
				t.Fatalf("got %d %s, want a refusal", rr.Code, rr.Body.String())
			}
			if now, _ := os.ReadFile(path); string(now) != string(before) {
				t.Fatal("the file changed although the list is refused")
			}
			for _, leak := range []string{"https://gateway", "user@gateway", "gateway example"} {
				if strings.Contains(rr.Body.String(), leak) {
					t.Errorf("the refusal echoes an entry: %s", rr.Body.String())
				}
			}
		})
	}

	// Clearing the list writes the empty list, the default.
	etag, _, _ = configGet(t, s)
	rr = putKeys(t, s, keysBody(etag, `{"key":"`+key+`","value":[]}`), true)
	if rr.Code != http.StatusOK {
		t.Fatalf("clearing the list: %d %s", rr.Code, rr.Body.String())
	}
	loaded, err = config.Load(config.LoadOptions{GlobalPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Security.Assessments.LLMRTAllowedHosts; len(got) != 0 {
		t.Fatalf("hosts after clearing = %v", got)
	}
}
