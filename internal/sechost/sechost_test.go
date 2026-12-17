package sechost

import (
	"errors"
	"slices"
	"testing"
)

// The SSH argument check: only an alias of the safe shape reaches ssh, and
// it always comes after "--", with the one fixed remote command last.
func TestSSHArgs(t *testing.T) {
	cases := []struct {
		alias string
		ok    bool
	}{
		{"prod-db-7", true},
		{"deploy@10.0.0.5", true},
		{"web.example.internal", true},
		{"", false},
		{"-oProxyCommand=sh", false},
		{"-v", false},
		{"host;rm -rf /", false},
		{"host name", false},
		{"$(id)", false},
		{"host`id`", false},
		{"host|cat", false},
		{"a'b", false},
		{"host\nid", false},
	}
	for _, c := range cases {
		args, err := SSHArgs(c.alias, true)
		if c.ok != (err == nil) {
			t.Errorf("%q: err %v, want ok=%v", c.alias, err, c.ok)
			continue
		}
		if !c.ok {
			if !errors.Is(err, ErrBadAlias) || args != nil {
				t.Errorf("%q: refused without ErrBadAlias or with args %v", c.alias, args)
			}
			continue
		}
		want := []string{"-T", "-o", "ConnectTimeout=20", "-o", "BatchMode=yes", "--", c.alias, RemoteCommand}
		if !slices.Equal(args, want) {
			t.Errorf("%q: args %q", c.alias, args)
		}
	}
	if args, _ := SSHArgs("h", false); slices.Contains(args, "BatchMode=yes") {
		t.Errorf("a terminal run may prompt: %q", args)
	}
}
