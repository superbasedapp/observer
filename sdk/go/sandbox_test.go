package superbased

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// sandbox_test.go: sdk/contract/sandbox-cases.json (cases, node_checks,
// client_errors) through SandboxClient against a fake node.

type sbxCase struct {
	Name string `json:"name"`
	Call struct {
		Op      string         `json:"op"`
		Box     string         `json:"box"`
		Args    map[string]any `json:"args"`
		Options map[string]any `json:"options"`
	} `json:"call"`
	Request struct {
		Method string            `json:"method"`
		Path   string            `json:"path"`
		Query  map[string]string `json:"query"`
		Body   json.RawMessage   `json:"body"`
	} `json:"request"`
	Response struct {
		Status int               `json:"status"`
		Body   json.RawMessage   `json:"body"`
		NDJSON []json.RawMessage `json:"ndjson"`
	} `json:"response"`
	Expect struct {
		Result json.RawMessage  `json:"result"`
		Error  map[string]any   `json:"error"`
		Events []map[string]any `json:"events"`
	} `json:"expect"`
}

type sbxContract struct {
	Auth struct {
		Header      string `json:"header"`
		Scheme      string `json:"local_scheme"`
		TokenEnv    string `json:"token_env"`
		NodeEnv     string `json:"node_env"`
		DefaultNode string `json:"default_node"`
	} `json:"auth"`
	Prefixes struct {
		Local string `json:"local"`
	} `json:"prefixes"`
	Token      string `json:"token"`
	NodeChecks []struct {
		Node string `json:"node"`
		OK   bool   `json:"ok"`
	} `json:"node_checks"`
	ClientErrors []struct {
		Name   string `json:"name"`
		Token  string `json:"token"`
		Node   string `json:"node"`
		Expect struct {
			Error map[string]any `json:"error"`
		} `json:"expect"`
	} `json:"client_errors"`
	Cases []sbxCase `json:"cases"`
}

func loadSandboxContract(t *testing.T) sbxContract {
	t.Helper()
	var c sbxContract
	readContract(t, "sandbox-cases.json", &c)
	return c
}

// sbxCleanEnv empties the sandbox environment variables for one test.
func sbxCleanEnv(t *testing.T) {
	t.Helper()
	t.Setenv(SandboxAppTokenEnv, "")
	t.Setenv(SandboxNodeEnv, "")
}

type sbxSeen struct {
	n                      int
	method, path, rawQuery string
	header                 http.Header
	body                   []byte
}

func sbxStub(t *testing.T, c sbxCase, seen *sbxSeen) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*seen = sbxSeen{n: seen.n + 1, method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery, header: r.Header.Clone(), body: b}
		if c.Response.NDJSON != nil {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(c.Response.Status)
			for _, l := range c.Response.NDJSON {
				_, _ = w.Write(append(append([]byte{}, l...), '\n'))
			}
			return
		}
		var s string
		if json.Unmarshal(c.Response.Body, &s) == nil {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(c.Response.Status)
			_, _ = io.WriteString(w, s)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(c.Response.Status)
		_, _ = w.Write(c.Response.Body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func argStr(m map[string]any, k string) string { s, _ := m[k].(string); return s }
func argInt(m map[string]any, k string) int64  { f, _ := m[k].(float64); return int64(f) }

func argCreate(a map[string]any) SandboxCreateOptions {
	return SandboxCreateOptions{Profile: argStr(a, "profile"), MinIsolation: argStr(a, "minIsolation"), Network: argStr(a, "network"), TTLSeconds: int(argInt(a, "ttl")), RunID: argStr(a, "runId")}
}

func argLimits(v any) SandboxLimits {
	m, _ := v.(map[string]any)
	return SandboxLimits{WallMS: argInt(m, "wall_ms"), OutputBytes: argInt(m, "output_bytes")}
}

func argFiles(t *testing.T, v any) []SandboxFile {
	list, _ := v.([]any)
	var out []SandboxFile
	for _, x := range list {
		m := x.(map[string]any)
		f := SandboxFile{Path: argStr(m, "path"), Text: argStr(m, "content")}
		if b, ok := m["bytes_b64"].(string); ok {
			var err error
			if f.Bytes, err = base64.StdEncoding.DecodeString(b); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, f)
	}
	return out
}

func argEnv(v any) map[string]string {
	m, _ := v.(map[string]any)
	if m == nil {
		return nil
	}
	out := map[string]string{}
	for k, x := range m {
		out[k], _ = x.(string)
	}
	return out
}

func argCmd(a map[string]any) SandboxCommand {
	if v, ok := a["argv"].([]any); ok {
		argv := make([]string, len(v))
		for i, s := range v {
			argv[i] = s.(string)
		}
		return SandboxArgv(argv...)
	}
	return SandboxCode(argStr(a, "code"), argStr(a, "runtime"))
}

// sbxPerform runs a case's call; answers the result (wire names), the
// error and the events.
func sbxPerform(t *testing.T, ctx context.Context, cl *SandboxClient, c sbxCase) (any, []map[string]any, error) {
	a, o := c.Call.Args, c.Call.Options
	switch c.Call.Op {
	case "status":
		r, err := cl.Status(ctx)
		return r, nil, err
	case "create":
		b, err := cl.Create(ctx, argCreate(a))
		if err != nil {
			return nil, nil, err
		}
		return b.Info, nil, nil
	case "extend":
		b := cl.Box(c.Call.Box)
		info, err := b.Extend(ctx, SandboxExtendOptions{TTLSeconds: int(argInt(a, "ttl"))})
		if err == nil && !reflect.DeepEqual(info, b.Info) {
			t.Fatalf("extend did not update the handle: %+v vs %+v", info, b.Info)
		}
		return info, nil, err
	case "writeFiles":
		n, err := cl.Box(c.Call.Box).WriteFiles(ctx, argFiles(t, a["files"]))
		return map[string]any{"written": n}, nil, err
	case "readFile":
		f, err := cl.Box(c.Call.Box).ReadFile(ctx, argStr(a, "path"), int(argInt(a, "max")))
		return map[string]any{"content_b64": base64.StdEncoding.EncodeToString(f.Data), "size": f.Size}, nil, err
	case "run":
		ro := SandboxRunOptions{Limits: argLimits(o["limits"]), Env: argEnv(o["env"])}
		if s, _ := o["stream"].(bool); s {
			var evs []map[string]any
			r, err := cl.Box(c.Call.Box).RunStream(ctx, argCmd(a), ro, func(ev SandboxRunEvent) {
				evs = append(evs, map[string]any{"type": ev.Type, "data": ev.Data})
			})
			return r, evs, err
		}
		r, err := cl.Box(c.Call.Box).Run(ctx, argCmd(a), ro)
		return r, nil, err
	case "stop":
		ok, err := cl.Box(c.Call.Box).Stop(ctx)
		return map[string]any{"deleted": ok}, nil, err
	case "runCode":
		r, err := cl.RunCode(ctx, argStr(a, "code"), SandboxRunCodeOptions{SandboxCreateOptions: argCreate(a), Runtime: argStr(a, "runtime"), Files: argFiles(t, a["files"]), Limits: argLimits(a["limits"])})
		return r, nil, err
	}
	t.Fatalf("unknown op %s", c.Call.Op)
	return nil, nil, nil
}

// sbxNorm turns a value into its JSON form (wire names), keeping only
// want's keys.
func sbxNorm(t *testing.T, v any, want json.RawMessage) (got, exp map[string]any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &exp); err != nil {
		t.Fatal(err)
	}
	for k := range got {
		if _, ok := exp[k]; !ok {
			delete(got, k)
		}
	}
	return got, exp
}

// sbxNoToken fails when the token shows anywhere in an error.
func sbxNoToken(t *testing.T, err error, tok string) {
	t.Helper()
	if err == nil || tok == "" {
		return
	}
	for _, s := range []string{err.Error(), fmt.Sprintf("%v", err), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		if strings.Contains(s, tok) {
			t.Fatalf("the token shows in an error: %s", s)
		}
	}
}

func TestSandboxContractHeader(t *testing.T) {
	C := loadSandboxContract(t)
	if C.Auth.Header != "Authorization" || C.Auth.Scheme != "Bearer" || C.Auth.TokenEnv != SandboxAppTokenEnv || C.Auth.NodeEnv != SandboxNodeEnv || C.Auth.DefaultNode != DefaultSandboxNode || C.Prefixes.Local != SandboxPrefix {
		t.Fatalf("contract auth/prefix drifted from the SDK: %+v %+v", C.Auth, C.Prefixes)
	}
	if len(C.Cases) == 0 || len(C.NodeChecks) == 0 || len(C.ClientErrors) == 0 {
		t.Fatal("contract has no cases")
	}
}

func TestSandboxContract(t *testing.T) {
	C := loadSandboxContract(t)
	for _, c := range C.Cases {
		t.Run(c.Name, func(t *testing.T) {
			sbxCleanEnv(t)
			var seen sbxSeen
			srv := sbxStub(t, c, &seen)
			cl := NewSandboxClient(SandboxOptions{NodeURL: srv.URL, AppToken: C.Token})
			res, evs, err := sbxPerform(t, context.Background(), cl, c)
			sbxNoToken(t, err, C.Token)
			if seen.n != 1 {
				t.Fatalf("%d requests, want 1", seen.n)
			}
			if seen.method != c.Request.Method || seen.path != c.Request.Path {
				t.Fatalf("request %s %s, want %s %s", seen.method, seen.path, c.Request.Method, c.Request.Path)
			}
			q := map[string]string{}
			vals, _ := url.ParseQuery(seen.rawQuery)
			for k := range vals {
				q[k] = vals.Get(k)
			}
			if c.Request.Query != nil || len(q) > 0 {
				if !reflect.DeepEqual(q, c.Request.Query) {
					t.Fatalf("query %v, want %v", q, c.Request.Query)
				}
			}
			if strings.Contains(seen.rawQuery, C.Token) || strings.Contains(string(seen.body), C.Token) {
				t.Fatal("the token was sent outside the Authorization header")
			}
			if c.Request.Body != nil {
				var got, want any
				_ = json.Unmarshal(seen.body, &got)
				_ = json.Unmarshal(c.Request.Body, &want)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("body %s, want %s", seen.body, c.Request.Body)
				}
			} else if len(seen.body) != 0 {
				t.Fatalf("body %s, want none", seen.body)
			}
			if auth := seen.header.Get("Authorization"); auth != "Bearer "+C.Token {
				t.Fatalf("auth %q", auth)
			}
			for k, vs := range seen.header {
				if k == "Authorization" {
					continue
				}
				for _, v := range vs {
					if strings.Contains(v, C.Token) {
						t.Fatalf("the token was sent in header %s", k)
					}
				}
			}
			for _, h := range []string{"Origin", "Referer", "Sec-Fetch-Site", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
				if seen.header.Get(h) != "" {
					t.Fatalf("sent %s", h)
				}
			}
			if c.Expect.Error != nil {
				var se *SandboxError
				if !errors.As(err, &se) {
					t.Fatalf("err %v, want %v", err, c.Expect.Error)
				}
				got := map[string]any{"code": se.Code, "status": float64(se.Status), "message": se.Message}
				for k := range got {
					if _, ok := c.Expect.Error[k]; !ok {
						delete(got, k)
					}
				}
				if !reflect.DeepEqual(got, c.Expect.Error) {
					t.Fatalf("error %v, want %v", got, c.Expect.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, want := sbxNorm(t, res, c.Expect.Result)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("result %v, want %v", got, want)
			}
			if c.Expect.Events != nil {
				g, _ := json.Marshal(evs)
				w, _ := json.Marshal(c.Expect.Events)
				if string(g) != string(w) {
					t.Fatalf("events %s, want %s", g, w)
				}
			}
		})
	}
}

func TestSandboxNodeChecks(t *testing.T) {
	C := loadSandboxContract(t)
	// Every call goes through a transport that records it and answers a
	// fixed status, so no request leaves the test.
	var asked []string
	transportMu.Lock()
	testTransport = func(bool) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			asked = append(asked, r.URL.String())
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"app_id":"a"}`)),
				Request:    r,
			}, nil
		})
	}
	transportMu.Unlock()
	t.Cleanup(func() {
		transportMu.Lock()
		testTransport = nil
		transportMu.Unlock()
	})
	for _, nc := range C.NodeChecks {
		t.Run(nc.Node, func(t *testing.T) {
			sbxCleanEnv(t)
			if got := SandboxNodeIsLoopback(nc.Node); got != nc.OK {
				t.Fatalf("SandboxNodeIsLoopback(%q) = %v, want %v", nc.Node, got, nc.OK)
			}
			asked = nil
			st, err := NewSandboxClient(SandboxOptions{NodeURL: nc.Node, AppToken: C.Token}).Status(context.Background())
			if nc.OK {
				if err != nil || st.AppID != "a" || len(asked) != 1 || !strings.HasPrefix(asked[0], strings.TrimRight(nc.Node, "/")+SandboxPrefix) {
					t.Fatalf("loopback node %s: %v, asked %v", nc.Node, err, asked)
				}
				return
			}
			var se *SandboxError
			if !errors.As(err, &se) || se.Code != SandboxErrNodeNotLoopback || se.Status != 0 || len(asked) != 0 {
				t.Fatalf("err %v asked %v, want node_not_loopback and no request", err, asked)
			}
			sbxNoToken(t, err, C.Token)
		})
	}
}

func TestSandboxClientErrors(t *testing.T) {
	C := loadSandboxContract(t)
	for _, ce := range C.ClientErrors {
		t.Run(ce.Name, func(t *testing.T) {
			sbxCleanEnv(t)
			node := ce.Node
			if ce.Name == "unreachable" {
				// A closed port on 127.0.0.1 (the contract's port 1 may be
				// open on a test host).
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				node = "http://" + ln.Addr().String()
				_ = ln.Close()
			}
			for _, n := range []string{ce.Node, node} {
				_, err := NewSandboxClient(SandboxOptions{NodeURL: n, AppToken: ce.Token}).Create(context.Background(), SandboxCreateOptions{})
				var se *SandboxError
				if !errors.As(err, &se) {
					t.Fatalf("%s: err %v, want %v", n, err, ce.Expect.Error)
				}
				if se.Code != ce.Expect.Error["code"] || float64(se.Status) != ce.Expect.Error["status"] {
					t.Fatalf("%s: error %s/%d, want %v", n, se.Code, se.Status, ce.Expect.Error)
				}
				sbxNoToken(t, err, ce.Token)
				if se.Code == SandboxErrNodeUnreachable {
					u, _ := url.Parse(n)
					if !strings.Contains(se.Message, u.Host) || !strings.Contains(se.Message, "observer start") {
						t.Fatalf("unreachable message %q does not name the node and `observer start`", se.Message)
					}
				}
			}
		})
	}
}

// TestSandboxNoTokenSendsNothing: no token raises no_app_token before any
// request; SUPERBASED_APP_TOKEN and SUPERBASED_NODE_URL are read.
func TestSandboxNoTokenSendsNothing(t *testing.T) {
	sbxCleanEnv(t)
	var hits int
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		auth = r.Header.Get("Authorization")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"box":{"id":"sbx-env"}}`)
	}))
	defer srv.Close()
	t.Setenv(SandboxNodeEnv, srv.URL)
	_, err := NewSandboxClient(SandboxOptions{}).Create(context.Background(), SandboxCreateOptions{})
	var se *SandboxError
	if !errors.As(err, &se) || se.Code != SandboxErrNoAppToken || se.Status != 0 || hits != 0 {
		t.Fatalf("no token: %v hits %d", err, hits)
	}
	t.Setenv(SandboxAppTokenEnv, "sbat1_env")
	b, err := NewSandboxClient(SandboxOptions{}).Create(context.Background(), SandboxCreateOptions{})
	if err != nil || b.ID() != "sbx-env" || auth != "Bearer sbat1_env" {
		t.Fatalf("env token: %v %q", err, auth)
	}
	// The option wins over the environment.
	if _, err := NewSandboxClient(SandboxOptions{AppToken: "sbat1_opt"}).Create(context.Background(), SandboxCreateOptions{}); err != nil || auth != "Bearer sbat1_opt" {
		t.Fatalf("option token: %v %q", err, auth)
	}
	// A non-loopback environment node is refused like an option.
	t.Setenv(SandboxNodeEnv, "http://10.0.0.1:8081")
	hits = 0
	_, err = NewSandboxClient(SandboxOptions{}).Create(context.Background(), SandboxCreateOptions{})
	if !errors.As(err, &se) || se.Code != SandboxErrNodeNotLoopback || hits != 0 {
		t.Fatalf("env node: %v", err)
	}
}

// TestSandboxNeverFollowsRedirects: a redirect is an answer, not a hop.
func TestSandboxNeverFollowsRedirects(t *testing.T) {
	sbxCleanEnv(t)
	var other int
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other++ }))
	defer away.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, away.URL+"/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	_, err := NewSandboxClient(SandboxOptions{NodeURL: srv.URL, AppToken: "sbat1_secret"}).Status(context.Background())
	var se *SandboxError
	if !errors.As(err, &se) || se.Code != "http_302" || se.Status != 302 || other != 0 {
		t.Fatalf("redirect: %v (other %d)", err, other)
	}
	sbxNoToken(t, err, "sbat1_secret")
}

// TestSandboxTokenNeverPrinted: the token never shows in the client's or
// options' printed form, nor in a message a node echoed it in.
func TestSandboxTokenNeverPrinted(t *testing.T) {
	sbxCleanEnv(t)
	const tok = "sbat1_printTOKENprint"
	o := SandboxOptions{AppToken: tok, NodeURL: "http://127.0.0.1:8081"}
	cl := NewSandboxClient(o)
	box := cl.Box("sbx-1")
	for _, s := range []string{fmt.Sprint(o), fmt.Sprintf("%+v", o), fmt.Sprintf("%#v", o), fmt.Sprint(cl), fmt.Sprintf("%+v", cl), fmt.Sprintf("%#v", cl), fmt.Sprintf("%+v", box), fmt.Sprintf("%+v", *box)} {
		if strings.Contains(s, tok) {
			t.Fatalf("the token shows in %s", s)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		echo := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path == SandboxPrefix+"/status" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"bad_token","message":"token `+echo+` is unknown"}`)
			return
		}
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "oops "+echo)
	}))
	defer srv.Close()
	cl = NewSandboxClient(SandboxOptions{AppToken: tok, NodeURL: srv.URL})
	_, err := cl.Status(context.Background())
	sbxNoToken(t, err, tok)
	_, err = cl.Box("x").Stop(context.Background())
	sbxNoToken(t, err, tok)
	_, err = NewSandboxClient(SandboxOptions{AppToken: tok, NodeURL: "http://example.com/" + tok}).Status(context.Background())
	sbxNoToken(t, err, tok)
}

// TestSandboxStreamWithoutExit: a stream that ends with no exit event is an
// error, not a silent empty result.
func TestSandboxStreamWithoutExit(t *testing.T) {
	sbxCleanEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"type":"stdout","data":"a\n"}`+"\n")
	}))
	defer srv.Close()
	r, err := NewSandboxClient(SandboxOptions{AppToken: "sbat1_x", NodeURL: srv.URL}).Box("b").RunStream(context.Background(), SandboxArgv("ls"), SandboxRunOptions{}, nil)
	var se *SandboxError
	if !errors.As(err, &se) || se.Code != "stream_ended" || r.ExitCode != -1 {
		t.Fatalf("err %v exit %d", err, r.ExitCode)
	}
}

// TestSandboxExitMinusOneOnFailure: a run whose answer is cut off, or that
// was refused, answers ExitCode -1, never 0.
func TestSandboxExitMinusOneOnFailure(t *testing.T) {
	sbxCleanEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/gone/exec") {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":"not_found","message":"This app has no open box with that id."}`)
			return
		}
		w.Header().Set("Content-Length", "200")
		_, _ = io.WriteString(w, `{"result":{"exit_`)
	}))
	defer srv.Close()
	cl := NewSandboxClient(SandboxOptions{AppToken: "sbat1_x", NodeURL: srv.URL})
	r, err := cl.Box("b").Run(context.Background(), SandboxArgv("ls"), SandboxRunOptions{})
	var se *SandboxError
	if !errors.As(err, &se) || se.Code != "transport" || r.ExitCode != -1 {
		t.Fatalf("cut off: %v exit %d", err, r.ExitCode)
	}
	r, err = cl.Box("gone").Run(context.Background(), SandboxArgv("ls"), SandboxRunOptions{})
	if !errors.As(err, &se) || se.Code != "not_found" || se.Status != 404 || r.ExitCode != -1 {
		t.Fatalf("gone: %v exit %d", err, r.ExitCode)
	}
	var plain SandboxRunResult
	if err := json.Unmarshal([]byte(`{"outcome":"error"}`), &plain); err != nil || plain.ExitCode != -1 {
		t.Fatalf("no exit_code: %+v %v", plain, err)
	}
	if err := json.Unmarshal([]byte(`{"exit_code":0}`), &plain); err != nil || plain.ExitCode != 0 {
		t.Fatalf("exit_code 0: %+v %v", plain, err)
	}
}

// TestSandboxTimeoutIsTimeout: the SDK's own timeout firing is code
// timeout, not node_unreachable; the caller's cancel is canceled.
func TestSandboxTimeoutIsTimeout(t *testing.T) {
	sbxCleanEnv(t)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	cl := NewSandboxClient(SandboxOptions{AppToken: "sbat1_x", NodeURL: srv.URL, Timeout: 50 * time.Millisecond})
	_, err := cl.Status(context.Background())
	var se *SandboxError
	if !errors.As(err, &se) || se.Code != SandboxErrTimeout || se.Status != 0 {
		t.Fatalf("timeout: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	_, err = cl.Box("b").Run(ctx, SandboxArgv("ls"), SandboxRunOptions{})
	if !errors.As(err, &se) || se.Code != "canceled" || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	// The caller's own deadline is a timeout, not a cancel, and still
	// unwraps to the context's error.
	dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer dcancel()
	_, err = cl.Box("b").Run(dctx, SandboxArgv("ls"), SandboxRunOptions{})
	if !errors.As(err, &se) || se.Code != SandboxErrTimeout || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(se.Message, "deadline") {
		t.Fatalf("caller deadline: %v", err)
	}
}

// TestSandboxTimeoutsAboveTheNode: a create waits at least 6 minutes and a
// run its wall time plus a minute.
func TestSandboxTimeoutsAboveTheNode(t *testing.T) {
	cl := NewSandboxClient(SandboxOptions{Timeout: time.Second})
	if got := cl.createTimeout(); got != 6*time.Minute {
		t.Fatalf("create timeout %s", got)
	}
	if got := runTimeout(SandboxLimits{}); got != 11*time.Minute {
		t.Fatalf("default run timeout %s", got)
	}
	if got := runTimeout(SandboxLimits{WallMS: 5000}); got != 65*time.Second {
		t.Fatalf("run timeout %s", got)
	}
}

// TestSandboxEnvChecked: a bad environment name is refused before any call.
func TestSandboxEnvChecked(t *testing.T) {
	sbxCleanEnv(t)
	cl := NewSandboxClient(SandboxOptions{AppToken: "sbat1_x", NodeURL: "http://127.0.0.1:1"})
	for _, env := range []map[string]string{{"": "x"}, {"A=B": "x"}} {
		r, err := cl.Box("b").Run(context.Background(), SandboxArgv("ls"), SandboxRunOptions{Env: env})
		var se *SandboxError
		if !errors.As(err, &se) || se.Code != "bad_request" || r.ExitCode != -1 {
			t.Fatalf("env %v: %v", env, err)
		}
	}
}
