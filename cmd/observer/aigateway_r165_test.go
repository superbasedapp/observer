package main

import (
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/marmutapp/superbased-observer/internal/policy"
)

// aigwR165Verbs are the `observer aigateway` leaves R-165 must deny an agent
// (lane AIGW-D, review item 1): each changes the organization's AI gateway,
// or the admin token this machine holds for it.
var aigwR165Verbs = map[string]string{
	"aigateway setup":             "adds a provider upstream with a provider key",
	"aigateway upstreams add":     "adds an upstream with a provider key",
	"aigateway upstreams disable": "turns an upstream off",
	"aigateway keys mint":         "mints a gateway key",
	"aigateway policy set":        "replaces the model policy",
	"aigateway token set":         "keeps an organization admin API token on this machine",
	"aigateway token clear":       "removes the kept admin API token",
}

// aigwR165VerbExceptions are the leaves R-165 lets through: reads.
var aigwR165VerbExceptions = map[string]string{
	"aigateway status":         "read",
	"aigateway providers":      "read",
	"aigateway upstreams list": "read",
	"aigateway policy show":    "read",
	"aigateway env":            "read: prints the address and names the key file, never the key",
	"aigateway token status":   "read: names the source, never the token",
}

// TestEveryAIGatewayVerbIsR165OrExcepted walks every leaf of `observer
// aigateway`: each is an R-165 denial or a reasoned exception, so a new
// write cannot land without a decision.
func TestEveryAIGatewayVerbIsR165OrExcepted(t *testing.T) {
	e, err := policy.New(policy.Config{Mode: policy.ModeEnforce, Home: "/home/u"})
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	verdict := func(line string) policy.Verdict {
		return e.Evaluate(policy.Event{Kind: policy.KindShellExec, Target: line, Cwd: "/home/u/p", ProjectRoot: "/home/u/p", SessionID: "s", Now: time.Now()})
	}
	seen := map[string]bool{}
	var walk func(c *cobra.Command, path string)
	walk = func(c *cobra.Command, path string) {
		path = strings.TrimSpace(path + " " + c.Name())
		if c.RunE != nil || c.Run != nil {
			seen[path] = true
			_, deny := aigwR165Verbs[path]
			_, exc := aigwR165VerbExceptions[path]
			switch {
			case deny && exc:
				t.Errorf("%q is in both tables", path)
			case !deny && !exc:
				t.Errorf("`observer %s` is neither an R-165 verb row (aigwR165Verbs plus a row in internal/policy/rules_selfapproval.go) nor a reasoned exception", path)
			case deny:
				if v := verdict("observer " + path); v.RuleID != "R-165" || v.Decision != policy.DecisionDeny {
					t.Errorf("`observer %s` %s, but R-165 does not deny it (got %s/%s)", path, aigwR165Verbs[path], v.RuleID, v.Decision)
				}
			default:
				if v := verdict("observer " + path); v.RuleID == "R-165" {
					t.Errorf("`observer %s` is a read, but R-165 matches it", path)
				}
			}
		}
		for _, s := range c.Commands() {
			walk(s, path)
		}
	}
	walk(newAIGatewayCmd(), "")
	for _, tbl := range []map[string]string{aigwR165Verbs, aigwR165VerbExceptions} {
		for p := range tbl {
			if !seen[p] {
				t.Errorf("table names `observer %s`, which is not an aigateway verb (stale row)", p)
			}
		}
	}
}
