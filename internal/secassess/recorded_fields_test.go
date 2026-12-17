package secassess

import (
	"strings"
	"testing"
	"time"
)

// TestHiddenRecordedFields has one row per place a secret field can sit and
// per name rule: the value goes, the name and the other fields stay.
func TestHiddenRecordedFields(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"query pwd", "/login?user=ann&pwd=hunter2&x=1", "/login?user=ann&pwd=[REDACTED]&x=1"},
		{"query sid and otp", "/a?sid=abc123&otp=998877", "/a?sid=[REDACTED]&otp=[REDACTED]"},
		{"query upper case", "/a?PWD=zz&Code=q", "/a?PWD=[REDACTED]&Code=[REDACTED]"},
		{"query credential prefix", "/a?credentialId=AbC&n=1", "/a?credentialId=[REDACTED]&n=1"},
		{"query encoded name", "/a?p%77d=zz", "/a?p%77d=[REDACTED]"},
		{"query array name", "/a?user[pwd]=zz&user[name]=ann", "/a?user[pwd]=[REDACTED]&user[name]=ann"},
		{"query session prefix", "/a?session=1&sessionId=2&sessions=3", "/a?session=[REDACTED]&sessionId=[REDACTED]&sessions=[REDACTED]"},
		{"form body", "user=ann&pass=s3cret&remember=1", "user=ann&pass=[REDACTED]&remember=1"},
		{"form passwd", "passwd=a;b,c", "passwd=[REDACTED]"},
		{"form apostrophe", "/login?user=ann&pwd=O'Brien-s3cret&q=1", "/login?user=ann&pwd=[REDACTED]&q=1"},
		{"form hash and angle brackets", "user=ann&pwd=a#b<c>d&x=1", "user=ann&pwd=[REDACTED]&x=1"},
		{"html double-quoted link", `<a href="/login?pwd=abc&x=1">go</a>`, `<a href="/login?pwd=[REDACTED]&x=1">go</a>`},
		{"html single-quoted link", `<a href='/x?pwd=abc'>go</a> <p>after</p>`, `<a href='/x?pwd=[REDACTED] <p>after</p>`},
		{"json string holding a single-quoted link", `{"html":"<a href='/x?pwd=abc'>go</a>","n":1}`, `{"html":"<a href='/x?pwd=[REDACTED]","n":1}`},
		{"kept name holding a hidden one", "/login?next=/home?pwd=abc&x=1", "/login?next=/home?pwd=[REDACTED]&x=1"},
		{"json string holding a link", `{"next":"/login?pwd=abc","n":1}`, `{"next":"/login?pwd=[REDACTED]","n":1}`},
		{"kept names", "/a?passenger=2&encoded=1&user=ann", "/a?passenger=2&encoded=1&user=ann"},
		{"json string", `{"user":"ann","pwd":"hunter2"}`, `{"user":"ann","pwd":"[REDACTED]"}`},
		{"json spaced", `{"sid" : "abc", "n": 1}`, `{"sid" : "[REDACTED]", "n": 1}`},
		{"json number", `{"otp": 123456, "n": 1}`, `{"otp": "[REDACTED]", "n": 1}`},
		{"json credential object", `{"credentialId":{"a":["x","}"],"b":1},"n":2}`, `{"credentialId":"[REDACTED]","n":2}`},
		{"json escaped key", `{"pwd":"zz"}`, `{"pwd":"[REDACTED]"}`},
		{"json cut inside the value", `{"user":"ann","pwd":"hunt`, `{"user":"ann","pwd":"[REDACTED]"`},
		{"json inside a string", `{"body":"{\"sid\":\"abc\",\"n\":1}"}`, `{"body":"{\"sid\":\"[REDACTED]\",\"n\":1}"}`},
		{"json kept", `{"user":"ann","note":"code review"}`, `{"user":"ann","note":"code review"}`},
		{"json literal kept", `{"code":null,"n":true}`, `{"code":null,"n":true}`},
		{"already hidden", "pwd=[REDACTED]&a=1", "pwd=[REDACTED]&a=1"},
		{"empty value", "pwd=&a=1", "pwd=&a=1"},
		{"no field", "plain text", "plain text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := HiddenRecordedFields(tc.in); got != tc.want {
				t.Fatalf("HiddenRecordedFields(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if got := HiddenRecordedFields(HiddenRecordedFields(tc.in)); got != tc.want {
				t.Fatalf("not idempotent: %q", got)
			}
		})
	}
}

// TestHiddenRecordedFieldsWorkGrowsWithTheText feeds the hider 64 KB the app under
// test could choose, nested pairs and nested JSON keys, with a limit that is
// generous (a linear pass takes milliseconds; one that starts again for every
// nested pair took 77 seconds on the first).
func TestHiddenRecordedFieldsWorkGrowsWithTheText(t *testing.T) {
	for name, in := range map[string]string{
		"nested pairs":     strings.Repeat("a=", 32<<10),
		"nested JSON keys": strings.Repeat(`{"a":`, 13<<10) + strings.Repeat(`["pwd":"x`, 1<<10),
	} {
		start := time.Now()
		HiddenRecordedFields(in)
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s: %d bytes took %v", name, len(in), d)
		}
	}
}

// TestRecordedFieldName pins the name rules, one row each.
func TestRecordedFieldName(t *testing.T) {
	for name, want := range map[string]bool{
		"pass": true, "pwd": true, "passwd": true, "sid": true, "otp": true, "code": true, "session": true,
		"credentialId": true, "credentials": true, "sessionId": true, "PHPSESSID": true,
		"password": true, "new_password": true, "api_key": true, "X-Api-Key": true, "access_token": true,
		"client_secret": true, "authorization": true,
		"": false, "user": false, "passenger": false, "encoded": false, "codec": false, "side": false,
	} {
		if got := RecordedFieldName(name); got != want {
			t.Errorf("RecordedFieldName(%q) = %v, want %v", name, got, want)
		}
	}
}
