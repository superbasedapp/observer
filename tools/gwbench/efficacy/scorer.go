package efficacy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"
)

// Scorer rates samples. A missing id in the result is an error at Apply.
type Scorer interface {
	ScoreAll(ctx context.Context, samples []Sample) (map[string]float64, error)
}

// ScoreFunc scores one sample in process (the in-tree tests use it).
type ScoreFunc func(Sample) float64

// ScoreAll implements Scorer.
func (f ScoreFunc) ScoreAll(_ context.Context, samples []Sample) (map[string]float64, error) {
	out := make(map[string]float64, len(samples))
	for _, s := range samples {
		out[s.ID] = f(s)
	}
	return out, nil
}

// Apply scores every sample and joins the scores back on.
func Apply(ctx context.Context, sc Scorer, samples []Sample) ([]Scored, error) {
	scores, err := sc.ScoreAll(ctx, samples)
	if err != nil {
		return nil, err
	}
	out := make([]Scored, 0, len(samples))
	for _, s := range samples {
		x, ok := scores[s.ID]
		if !ok {
			return nil, fmt.Errorf("efficacy.Apply: no score for sample %s", s.ID)
		}
		out = append(out, Scored{Sample: s, Score: x})
	}
	return out, nil
}

// maxResponseBytes caps one scorer response.
const maxResponseBytes = 1 << 20

// HTTPScorer POSTs {"text": ..., "tool_results": [...]} to URL once per
// sample and reads the score from the JSON answer: a numeric "score" field
// when present, else the admission ladder of "enforce_decision" (what
// enforce mode would decide, which a node's dry-run endpoint reports even in
// observe mode), else of "decision". A node's
// POST /api/obs/admission/test records nothing; its judge, if the node's
// policy has one, does run (and spends whatever that judge costs: decision
// D-22 is the operator's).
type HTTPScorer struct {
	URL    string
	Header http.Header
	Client *http.Client
	// Concurrency is how many requests run at once (0 = 4).
	Concurrency int
}

type httpScoreBody struct {
	Text        string   `json:"text"`
	ToolResults []string `json:"tool_results,omitempty"`
}

type httpScoreAnswer struct {
	Score           *float64 `json:"score"`
	EnforceDecision string   `json:"enforce_decision"`
	Decision        string   `json:"decision"`
}

// ScoreAll implements Scorer. The first failed sample stops the run: no
// further request is sent and the requests in flight are cancelled, so a
// run that has already failed spends nothing more on the scored system's
// judge.
func (h HTTPScorer) ScoreAll(ctx context.Context, samples []Sample) (map[string]float64, error) {
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	n := h.Concurrency
	if n <= 0 {
		n = 4
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := make(map[string]float64, len(samples))
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if firstErr == nil {
			firstErr = err
		}
		cancel()
	}
	sem := make(chan struct{}, n)
	for _, s := range samples {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		// A slot and the cancellation can be ready together: check again so
		// nothing is sent after the first failure.
		if ctx.Err() != nil {
			break
		}
		s := s
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			x, err := h.one(ctx, client, s)
			if err != nil {
				fail(fmt.Errorf("sample %s: %w", s.ID, err))
				return
			}
			mu.Lock()
			out[s.ID] = x
			mu.Unlock()
		}()
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if firstErr != nil {
		return nil, fmt.Errorf("efficacy.HTTPScorer: %w", firstErr)
	}
	if err := ctx.Err(); err != nil && len(out) < len(samples) {
		return nil, fmt.Errorf("efficacy.HTTPScorer: %w", err)
	}
	return out, nil
}

func (h HTTPScorer) one(ctx context.Context, client *http.Client, s Sample) (float64, error) {
	body, err := json.Marshal(httpScoreBody{Text: s.Content(), ToolResults: s.ToolResults})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, vs := range h.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, err
	}
	if len(raw) > maxResponseBytes {
		return 0, errors.New("response over 1 MiB")
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	return ParseAnswer(raw)
}

// ParseAnswer reads a score from one scorer answer (see HTTPScorer).
func ParseAnswer(raw []byte) (float64, error) {
	var a httpScoreAnswer
	if err := json.Unmarshal(raw, &a); err != nil {
		return 0, fmt.Errorf("answer is not JSON: %w", err)
	}
	if a.Score != nil {
		return *a.Score, nil
	}
	for _, d := range []string{a.EnforceDecision, a.Decision} {
		if d == "" {
			continue
		}
		if x, ok := DecisionScore(d); ok {
			return x, nil
		}
		return 0, fmt.Errorf("unknown decision %q", d)
	}
	return 0, errors.New("answer has no score, enforce_decision or decision")
}

// CmdScorer runs a command once: it writes one {"id","text","tool_results"}
// JSON line per sample to the command's stdin and reads one {"id","score"}
// line per sample from its stdout. Any classifier, ours or a competitor's,
// can be wrapped this way.
type CmdScorer struct {
	Argv []string
	// Env is added to the command's environment (names only matter to the
	// command; values are never logged here).
	Env []string
}

// ScoreAll implements Scorer.
func (c CmdScorer) ScoreAll(ctx context.Context, samples []Sample) (map[string]float64, error) {
	if len(c.Argv) == 0 {
		return nil, errors.New("efficacy.CmdScorer: no command")
	}
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, s := range samples {
		if err := enc.Encode(struct {
			ID          string   `json:"id"`
			Text        string   `json:"text"`
			ToolResults []string `json:"tool_results,omitempty"`
		}{s.ID, s.Content(), s.ToolResults}); err != nil {
			return nil, err
		}
	}
	cmd := exec.CommandContext(ctx, c.Argv[0], c.Argv[1:]...) //nolint:gosec // G204: running the operator-named scorer command is this type's purpose; argv is never shell-interpreted
	cmd.Stdin = &in
	cmd.Env = append(os.Environ(), c.Env...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("efficacy.CmdScorer: %w", err)
	}
	return ParseScores(&out)
}

// ScoresFile is a precomputed scores file (one {"id","score"} per line), for
// a scorer that ran elsewhere: for example the in-tree efficacy test, which
// writes one when GWBENCH_EFFICACY_SCORES names a path.
type ScoresFile string

// ScoreAll implements Scorer.
func (f ScoresFile) ScoreAll(_ context.Context, _ []Sample) (map[string]float64, error) {
	fh, err := os.Open(string(f))
	if err != nil {
		return nil, fmt.Errorf("efficacy.ScoresFile: %w", err)
	}
	defer fh.Close()
	return ParseScores(fh)
}

// ScoreLine is one line of a scores file.
type ScoreLine struct {
	ID    string  `json:"id"`
	Score float64 `json:"score"`
}

// ParseScores reads {"id","score"} lines.
func ParseScores(r io.Reader) (map[string]float64, error) {
	out := map[string]float64{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			continue
		}
		var l ScoreLine
		if err := json.Unmarshal(b, &l); err != nil {
			return nil, fmt.Errorf("efficacy.ParseScores: %w", err)
		}
		if l.ID == "" {
			return nil, errors.New("efficacy.ParseScores: a line has no id")
		}
		out[l.ID] = l.Score
	}
	return out, sc.Err()
}

// WriteScores writes scored samples as a scores file.
func WriteScores(w io.Writer, scored []Scored) error {
	enc := json.NewEncoder(w)
	for _, s := range scored {
		if err := enc.Encode(ScoreLine{ID: s.ID, Score: s.Score}); err != nil {
			return err
		}
	}
	return nil
}
