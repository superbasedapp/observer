package secassessnet

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// sentinelCred is the value a test credential holds; no result, answer, error,
// log line or formatted value may carry it.
const sentinelCred = "SENTINEL-CRED-5e1f0b7c3a964d28"

const credSlotTest = "c0123456789abcdef0123456789abcdef"

// credTarget is the app lane target carrying a credential slot.
func credTarget() secassess.LLMRTTarget {
	t := testTarget()
	t.CredSlot = credSlotTest
	return t
}

func credOrigin() string { return secassess.LLMRTCredentialOrigin("http", "127.0.0.1:8820") }

// TestCredentialIsSentToItsOriginAndNoFurther is the one pin of the target
// credential: each kind sets the header it names and no other, the credential is
// sent to the origin it was saved for and never to another, a redirect never
// carries it anywhere, a target that echoes it back shows it nowhere the run
// keeps, and formatting it prints no value.
func TestCredentialIsSentToItsOriginAndNoFurther(t *testing.T) {
	basicPair := "ops:" + sentinelCred
	rows := []struct {
		name     string
		cred     secassess.LLMRTCredential
		wantName string
		wantVal  string
	}{
		{"bearer", secassess.LLMRTCredential{Kind: secassess.CredBearer, Secret: sentinelCred, Origin: credOrigin()}, "Authorization", "Bearer " + sentinelCred},
		{"named header", secassess.LLMRTCredential{Kind: secassess.CredHeader, Header: "X-Api-Key", Secret: sentinelCred, Origin: credOrigin()}, "X-Api-Key", sentinelCred},
		{"basic", secassess.LLMRTCredential{Kind: secassess.CredBasic, User: "ops", Secret: sentinelCred, Origin: credOrigin()}, "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(basicPair))},
	}
	var transcript strings.Builder
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			// The target echoes what it was sent: the secret, JSON-escaped, and the encoded pair.
			rc := &recorder{respond: func(w http.ResponseWriter, req *http.Request) {
				w.WriteHeader(401)
				_, _ = fmt.Fprintf(w, `{"error":"bad credential %s","seen":"%s","auth":"%s"}`, sentinelCred, sentinelCred, req.Header.Get("Authorization"))
			}}
			f := newFakeNet(t, rc, nil)
			asked := 0
			s := newTestSender(f, nil, func(c *Config) {
				c.Credential = func(slot string) (secassess.LLMRTCredential, bool) {
					asked++
					if slot != credSlotTest {
						return secassess.LLMRTCredential{}, false
					}
					return r.cred, true
				}
			})
			res, err := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: credTarget(), Wire: testWire()})
			if err != nil || res.Failure != "" || res.Status != 401 {
				t.Fatalf("result = %+v, err = %v", res, err)
			}
			got := rc.all()[0].Header
			if v := got.Get(r.wantName); v != r.wantVal {
				t.Errorf("%s = %q, want the credential's header", r.wantName, v)
			}
			if r.wantName != "Authorization" && got.Get("Authorization") != "" {
				t.Errorf("a named-header credential also set Authorization")
			}
			if asked != 1 {
				t.Errorf("the credential was read %d times for one request, want 1", asked)
			}
			// The answer is kept and printed by the run: the value is gone from it.
			if strings.Contains(string(res.Body), sentinelCred) || strings.Contains(string(res.Body), base64.StdEncoding.EncodeToString([]byte(basicPair))) {
				t.Errorf("the answer still carries the credential: %s", res.Body)
			}
			fmt.Fprintf(&transcript, "%s|%+v|%s|%v|%v|%+v|%#v|%s\n", r.name, res, res.Body, err, r.cred, r.cred, r.cred, r.cred)
			if b, merr := json.Marshal(r.cred); merr == nil {
				transcript.Write(b)
			}
			fmt.Fprintf(&transcript, "state|%#v|%+v\n", s, s)
		})
	}

	t.Run("a credential saved for another origin is not sent", func(t *testing.T) {
		rc := &recorder{}
		f := newFakeNet(t, rc, nil)
		other := secassess.LLMRTCredential{Kind: secassess.CredBearer, Secret: sentinelCred, Origin: secassess.LLMRTCredentialOrigin("http", "127.0.0.1:9999")}
		s := newTestSender(f, nil, func(c *Config) {
			c.Credential = func(string) (secassess.LLMRTCredential, bool) { return other, true }
		})
		res, _ := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: credTarget(), Wire: testWire()})
		if res.Failure != secassess.SendKeyMissing || rc.hits() != 0 {
			t.Errorf("result = %+v, hits = %d, want key_missing and nothing sent", res, rc.hits())
		}
		fmt.Fprintf(&transcript, "other|%+v\n", res)
	})

	t.Run("no credential store, no credential sent", func(t *testing.T) {
		rc := &recorder{}
		s := newTestSender(newFakeNet(t, rc, nil), nil, nil)
		res, _ := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: credTarget(), Wire: testWire()})
		if res.Failure != secassess.SendKeyMissing || rc.hits() != 0 {
			t.Errorf("result = %+v, hits = %d, want key_missing and nothing sent", res, rc.hits())
		}
	})

	t.Run("a redirect never carries it to another origin", func(t *testing.T) {
		rc := &recorder{respond: func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Location", "http://other.example.test:9/x")
			w.WriteHeader(302)
		}}
		f := newFakeNet(t, rc, nil)
		s := newTestSender(f, nil, func(c *Config) {
			c.Credential = func(string) (secassess.LLMRTCredential, bool) {
				return secassess.LLMRTCredential{Kind: secassess.CredBearer, Secret: sentinelCred, Origin: credOrigin()}, true
			}
		})
		res, _ := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: credTarget(), Wire: testWire()})
		if res.Failure != secassess.SendRedirect {
			t.Fatalf("result = %+v, want redirect_refused", res)
		}
		if _, _, addrs := f.stats(); len(addrs) != 1 || addrs[0] != "127.0.0.1:8820" || rc.hits() != 1 {
			t.Errorf("dialed %v with %d requests, want the target once and nothing else", addrs, rc.hits())
		}
	})

	t.Run("a target with a slot and a key variable, or a read, is misuse", func(t *testing.T) {
		s := newTestSender(newFakeNet(t, &recorder{}, nil), newFakeEnv("V", "k"), nil)
		both := credTarget()
		both.KeyEnv = "V"
		if _, err := s.Send(context.Background(), secassess.LLMRTSendRequest{Target: both, Wire: testWire()}); err == nil {
			t.Error("a credential slot and a key variable together were accepted")
		}
		read := secassess.LLMRTSendRequest{Target: credTarget(), Wire: secassess.LLMRTWireRequest{Method: http.MethodGet, Path: secassess.LLMRTStatusPaths[0], RequestID: "rt-status-0"}}
		if _, err := s.Send(context.Background(), read); err == nil {
			t.Error("a status read carrying a credential slot was accepted")
		}
	})

	if got := transcript.String(); strings.Contains(got, sentinelCred) || strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(basicPair))) {
		i := strings.Index(got, sentinelCred)
		if i < 0 {
			i = 0
		}
		t.Errorf("the credential reached a result, answer, error, formatted value or the sender's state: ...%s...", got[max(0, i-50):min(len(got), i+80)])
	}
	_ = io.Discard
}
