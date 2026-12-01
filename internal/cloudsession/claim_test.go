package cloudsession

import (
	"errors"
	"testing"
)

func TestClaimEmail(t *testing.T) {
	a, err := AgentByID("claude-code")
	if err != nil {
		t.Fatal(err)
	}
	file := func(body string) func(string) ([]byte, error) {
		return func(rel string) ([]byte, error) {
			if rel != ".claude.json" {
				return nil, errors.New("wrong file " + rel)
			}
			if body == "" {
				return nil, errors.New("missing")
			}
			return []byte(body), nil
		}
	}
	env := func(m map[string]string) LookupEnv {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	login := `{"oauthAccount":{"emailAddress":" file@example.test ","accountUuid":"u"}}`
	for _, c := range []struct {
		name       string
		env        map[string]string
		file       string
		want, from string
	}{
		{"env wins", map[string]string{"CLAUDE_CODE_USER_EMAIL": " env@example.test "}, login, "env@example.test", ClaimFromEnv},
		{"empty env falls to the login file", map[string]string{"CLAUDE_CODE_USER_EMAIL": "  "}, login, "file@example.test", ClaimFromFile},
		{"no env, login file", nil, login, "file@example.test", ClaimFromFile},
		{"no login account", nil, `{"userID":"x"}`, "", ClaimFromNone},
		{"not an object on the path", nil, `{"oauthAccount":"x"}`, "", ClaimFromNone},
		{"malformed file", nil, `{`, "", ClaimFromNone},
		{"nothing", nil, "", "", ClaimFromNone},
		{"git user.email is never a source", map[string]string{"GIT_AUTHOR_EMAIL": "git@example.test"}, "", "", ClaimFromNone},
	} {
		got, from := ClaimEmail(a.Claim, env(c.env), file(c.file))
		if got != c.want || from != c.from {
			t.Errorf("%s: got %q from %s, want %q from %s", c.name, got, from, c.want, c.from)
		}
	}
	if got, from := ClaimEmail(ClaimSource{}, env(map[string]string{"X": "y"}), file(login)); got != "" || from != ClaimFromNone {
		t.Errorf("zero claim source found %q (%s)", got, from)
	}
}
