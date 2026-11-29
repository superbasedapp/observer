package mock

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/tools/gwbench/timeline"
)

func post(t *testing.T, url, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEveryDialectStreamsExactUsageAndContent(t *testing.T) {
	cfg := Defaults()
	cfg.UsageInput = 1000
	srv := httptest.NewServer(New(cfg))
	defer srv.Close()
	cases := []struct {
		path string
		d    timeline.Dialect
		body string
	}{
		{"/v1/chat/completions", timeline.OpenAIChat, `{"model":"m","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"[gwbench:abc] hi"}]}`},
		{"/v1/responses", timeline.OpenAIResponses, `{"model":"m","stream":true,"input":"[gwbench:abc] hi"}`},
		{"/v1/messages", timeline.Anthropic, `{"model":"m","stream":true,"max_tokens":256,"messages":[{"role":"user","content":"[gwbench:abc] hi"}]}`},
	}
	for _, c := range cases {
		resp := post(t, srv.URL+c.path, c.body)
		p := timeline.NewParser(c.d)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		p.Feed(b, 1)
		tl := p.Close(2)
		if tl.ContentEvents != 20 || tl.Usage.Input != 1000 || tl.Usage.Output != 256 {
			t.Errorf("%s: %+v", c.path, tl)
		}
		if tl.ContentBytes != len(strings.Join(strings.Fields(strings.Repeat("ok ", 256)), " ")) {
			t.Errorf("%s: content bytes %d", c.path, tl.ContentBytes)
		}
	}
	// Whole (non-streamed) bodies carry the same usage.
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		resp := post(t, srv.URL+path, `{"model":"m","messages":[{"role":"user","content":"a b c"}],"input":"x"}`)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		u, has := timeline.WholeUsage(b)
		if !has || u.Input != 1000 || u.Output != 256 {
			t.Errorf("%s whole: %+v %v %s", path, u, has, b)
		}
	}
}

func TestLogRecordsIDAndDerivedUsage(t *testing.T) {
	m := New(Defaults())
	srv := httptest.NewServer(m)
	defer srv.Close()
	resp := post(t, srv.URL+"/openai/v1/chat/completions", `{"model":"mm","messages":[{"role":"system","content":"one two"},{"role":"user","content":"[gwbench:000000000000042] three four five"}]}`)
	resp.Body.Close()
	log := m.Log(0)
	if len(log) != 1 || log[0].ID != "000000000000042" || log[0].Model != "mm" || log[0].UsageInput != 15 || log[0].UsageOutput != 256 || log[0].Dialect != "openai-chat" {
		t.Fatalf("%+v", log)
	}
	if len(m.Log(1)) != 0 {
		t.Fatal("since filter")
	}
}

func TestFaultRowsAreDeterministic(t *testing.T) {
	cfg := Defaults()
	cfg.Rate429, cfg.Rate5xx = 0.25, 0.25
	srv := httptest.NewServer(New(cfg))
	defer srv.Close()
	counts := map[int]int{}
	first := map[string]int{}
	for i := 0; i < 400; i++ {
		id := strings.Repeat("a", 1+i%7) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
		resp := post(t, srv.URL+"/v1/chat/completions", `{"model":"m","messages":[{"role":"user","content":"[gwbench:`+id+`] x"}]}`)
		resp.Body.Close()
		counts[resp.StatusCode]++
		if prev, ok := first[id]; ok && prev != resp.StatusCode {
			t.Fatalf("id %s answered %d then %d", id, prev, resp.StatusCode)
		}
		first[id] = resp.StatusCode
	}
	if counts[429] < 60 || counts[500] < 60 || counts[200] < 120 {
		t.Fatalf("fault mix %v", counts)
	}
}

func TestResetAbortsTheStream(t *testing.T) {
	cfg := Defaults()
	cfg.RateReset = 1
	srv := httptest.NewServer(New(cfg))
	defer srv.Close()
	resp := post(t, srv.URL+"/v1/chat/completions", `{"model":"m","stream":true,"messages":[]}`)
	_, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err == nil {
		t.Fatal("expected a read error from the reset")
	}
}

func TestLeakMarkerIsSplitAcrossEvents(t *testing.T) {
	cfg := Defaults()
	cfg.LeakMarker, cfg.LeakSplit = "SECRET-CANARY-1234", 6
	plan := contentPlan(cfg)
	if len(plan) != 26 {
		t.Fatalf("plan has %d events", len(plan))
	}
	joined := strings.Join(plan, "")
	if !strings.Contains(joined, "SECRET-CANARY-1234") {
		t.Fatal("marker missing from the joined stream")
	}
	for _, p := range plan {
		if strings.Contains(p, "SECRET-CANARY-1234") {
			t.Fatal("marker must not be whole in any one event")
		}
	}
}

func TestDelaysAndSlowConsumer(t *testing.T) {
	cfg := Defaults()
	cfg.FirstByteDelay = 50 * time.Millisecond
	cfg.ChunkInterval = 2 * time.Millisecond
	cfg.SlowConsumerBPS = 20_000
	srv := httptest.NewServer(New(cfg))
	defer srv.Close()
	body := `{"model":"m","stream":true,"messages":[{"role":"user","content":"` + strings.Repeat("x ", 1000) + `"}]}`
	start := time.Now()
	resp := post(t, srv.URL+"/v1/chat/completions", body)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	// 2 KB at 20 KB/s = 100 ms, + 50 ms first byte, + 19 * 2 ms.
	if el := time.Since(start); el < 180*time.Millisecond {
		t.Fatalf("elapsed %v, want >= 180ms", el)
	}
}

func TestConfigRoute(t *testing.T) {
	m := New(Defaults())
	srv := httptest.NewServer(m)
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/_gwbench/config", strings.NewReader(`{"chunks":5}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if m.Config().Chunks != 5 || m.Config().OutputTokens != 256 {
		t.Fatalf("%+v", m.Config())
	}
}
