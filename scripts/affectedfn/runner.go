package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secaffected"
)

// runner.go is the reviewer runner: it sends each packet of one side that
// has no verdict yet to a configured model endpoint (the Messages API
// shape) and writes the answer as that side's verdict file. It is off
// until an endpoint, a model and the NAME of the environment variable
// holding the key are given; the key itself is read from the environment
// at send time and is never printed, logged or written. Any other
// reviewer (a person, a separate agent) writes the same verdict files.
//
// An answer that is not a valid verdict is recorded in the cost file and
// the batch goes on; a packet that has failed maxReviewTries times is left
// for a person (no verdict, so decide reads it as waiting, never decided).
// Only an endpoint or key failure stops the batch.

// runnerConfig is one runner invocation.
type runnerConfig struct {
	Endpoint string
	Model    string
	KeyEnv   string
	Side     string
	Max      int
	Timeout  time.Duration
	// client, when set, replaces the runner's own HTTP client (tests).
	client *http.Client
}

// maxReviewTries is how many invalid answers one packet gets before it is
// left for a person.
const maxReviewTries = 2

// The failure kinds a cost record carries.
const (
	failureEndpoint = "endpoint" // the endpoint or the key failed; not the packet's fault
	failureAnswer   = "answer"   // the answer was not a valid verdict; counts as a try
)

// errEndpoint marks an endpoint or key failure, which stops the batch.
var errEndpoint = errors.New("affectedfn review: endpoint")

// reviewResult is one runner batch: verdicts written, packets whose answer
// was not a valid verdict this time, and packets left for a person.
type reviewResult struct {
	Written int
	Failed  []string
	Left    []string
}

// runnerUsage is one sent packet's measured cost, appended to
// cost/review-<side>.jsonl.
type runnerUsage struct {
	Packet       string `json:"packet"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
	// Tokens is the total when the input and output split is not known
	// (an agent reviewer reports only a total).
	Tokens  int     `json:"tokens,omitempty"`
	Seconds float64 `json:"seconds"`
	Error   string  `json:"error,omitempty"`
	// Failure is the kind of failure: failureEndpoint or failureAnswer.
	Failure string `json:"failure,omitempty"`
}

// errRunnerOff is the runner's refusal when it is not configured.
var errRunnerOff = errors.New("affectedfn review: the runner is off until -endpoint, -model and -key-env are set (no key is read before that)")

// runReview sends side's waiting packets.
func runReview(ctx context.Context, w work, cfg runnerConfig) (res reviewResult, err error) {
	if cfg.Endpoint == "" || cfg.Model == "" || cfg.KeyEnv == "" {
		return res, errRunnerOff
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return res, fmt.Errorf("affectedfn review: -endpoint must be an https URL")
	}
	if !validSide(cfg.Side) {
		return res, fmt.Errorf("affectedfn review: -side %q (want a, b or c)", cfg.Side)
	}
	ents, err := os.ReadDir(w.packets(cfg.Side))
	if errors.Is(err, fs.ErrNotExist) {
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("affectedfn review: %w", err)
	}
	tries, err := answerFailures(w, cfg.Side)
	if err != nil {
		return res, err
	}
	var names []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "."+cfg.Side+".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	client := cfg.client
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	sent := 0
	for _, name := range names {
		if cfg.Max > 0 && sent >= cfg.Max {
			break
		}
		pid := strings.TrimSuffix(name, ".json")
		id := strings.TrimSuffix(pid, "."+cfg.Side)
		if _, err := os.Stat(w.verdict(id, cfg.Side)); err == nil {
			continue
		}
		if tries[pid] >= maxReviewTries {
			res.Left = append(res.Left, pid)
			continue
		}
		raw, err := readCapped(filepath.Join(w.packets(cfg.Side), name), secaffected.MaxPacketBytes)
		if err != nil {
			return res, err
		}
		start := time.Now()
		text, usage, err := sendPacket(ctx, client, cfg, raw)
		usage.Packet, usage.Seconds = pid, time.Since(start).Seconds()
		if err != nil {
			// The endpoint or the key failed: record it and stop, since
			// every other packet would fail the same way.
			usage.Error, usage.Failure = err.Error(), failureEndpoint
			if aerr := appendJSONL(w.costFile(cfg.Side), usage); aerr != nil {
				return res, aerr
			}
			return res, err
		}
		sent++
		verdict, verr := verdictOf(text, pid, cfg.Side)
		if verr != nil {
			usage.Error, usage.Failure = verr.Error(), failureAnswer
			res.Failed = append(res.Failed, pid)
			if tries[pid]+1 >= maxReviewTries {
				res.Left = append(res.Left, pid)
			}
		} else if err := writeFile(w.verdict(id, cfg.Side), verdict); err != nil {
			return res, err
		} else {
			res.Written++
		}
		if err := appendJSONL(w.costFile(cfg.Side), usage); err != nil {
			return res, err
		}
	}
	return res, nil
}

// verdictOf takes the verdict out of an answer, or says why it is not one.
func verdictOf(text, pid, side string) ([]byte, error) {
	obj, ok := firstJSONObject(text)
	if !ok {
		return nil, fmt.Errorf("affectedfn review: %s: the answer holds no JSON object", pid)
	}
	if _, err := secaffected.DecodeVerdict([]byte(obj), pid, side); err != nil {
		return nil, fmt.Errorf("affectedfn review: %s: %w", pid, err)
	}
	return []byte(obj), nil
}

// answerFailures counts, per packet, the earlier answers of side that were
// not a valid verdict (endpoint failures are not the packet's and do not
// count).
func answerFailures(w work, side string) (map[string]int, error) {
	out := map[string]int{}
	raw, err := os.ReadFile(w.costFile(side))
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("affectedfn review: %w", err)
	}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		var u runnerUsage
		if json.Unmarshal(line, &u) == nil && u.Failure == failureAnswer {
			out[u.Packet]++
		}
	}
	return out, nil
}

// sendPacket posts one packet and returns the answer's text.
func sendPacket(ctx context.Context, client *http.Client, cfg runnerConfig, packet []byte) (string, runnerUsage, error) {
	key := os.Getenv(cfg.KeyEnv)
	if key == "" {
		return "", runnerUsage{}, fmt.Errorf("%w: the environment variable named by -key-env is empty", errEndpoint)
	}
	body, err := json.Marshal(map[string]any{
		"model":      cfg.Model,
		"max_tokens": 2000,
		"system":     secaffected.Instructions,
		"messages":   []map[string]string{{"role": "user", "content": string(packet)}},
	})
	if err != nil {
		return "", runnerUsage{}, fmt.Errorf("affectedfn review: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return "", runnerUsage{}, fmt.Errorf("affectedfn review: %w", err)
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("x-api-key", key)
	resp, err := client.Do(req)
	if err != nil {
		return "", runnerUsage{}, fmt.Errorf("%w: send: %w", errEndpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", runnerUsage{}, fmt.Errorf("affectedfn review: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", runnerUsage{}, fmt.Errorf("%w: the endpoint answered %s", errEndpoint, resp.Status)
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", runnerUsage{}, fmt.Errorf("%w: the answer is not the Messages shape: %w", errEndpoint, err)
	}
	var text strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	return text.String(), runnerUsage{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens}, nil
}

// firstJSONObject finds the first balanced JSON object in s.
func firstJSONObject(s string) (string, bool) {
	start := strings.Index(s, "{")
	for start >= 0 {
		dec := json.NewDecoder(strings.NewReader(s[start:]))
		var v json.RawMessage
		if err := dec.Decode(&v); err == nil && len(v) > 0 && v[0] == '{' {
			return string(v), true
		}
		next := strings.Index(s[start+1:], "{")
		if next < 0 {
			break
		}
		start += next + 1
	}
	return "", false
}

func validSide(s string) bool {
	for _, x := range secaffected.Sides {
		if s == x {
			return true
		}
	}
	return false
}

// appendJSONL appends one JSON line to p.
func appendJSONL(p string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // a work-directory file
	if err != nil {
		return fmt.Errorf("affectedfn: %w", err)
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return fmt.Errorf("affectedfn: %w", err)
	}
	return f.Close()
}
