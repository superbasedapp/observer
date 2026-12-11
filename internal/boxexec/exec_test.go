package boxexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
)

// fakeProc is one process of the fake box: it serves out, then reports code. With
// block set it never ends until it is killed or closed.
type fakeProc struct {
	out    io.Reader
	code   int
	block  chan struct{}
	killed chan struct{}
	once   sync.Once
}

func (p *fakeProc) Read(b []byte) (int, error) {
	if p.block != nil {
		select {
		case <-p.block:
			return 0, io.EOF
		case <-p.killed:
			return 0, io.EOF
		}
	}
	return p.out.Read(b)
}
func (p *fakeProc) Write(b []byte) (int, error)                  { return len(b), nil }
func (p *fakeProc) PID() string                                  { return "1" }
func (p *fakeProc) Resize(context.Context, uint16, uint16) error { return nil }
func (p *fakeProc) Wait(context.Context) (int, error)            { return p.code, nil }
func (p *fakeProc) Kill(context.Context) error                   { p.once.Do(func() { close(p.killed) }); return nil }
func (p *fakeProc) Close() error                                 { return nil }

// fakeBox answers Exec by a function of the command line.
type fakeBox struct {
	mu      sync.Mutex
	execs   [][]string
	answer  func(argv []string) *fakeProc
	written map[string][]byte
}

func (b *fakeBox) Exec(_ context.Context, _ string, spec sandboxremote.ExecSpec) (sandboxremote.Process, error) {
	b.mu.Lock()
	b.execs = append(b.execs, spec.Argv)
	b.mu.Unlock()
	p := b.answer(spec.Argv)
	if p == nil {
		p = &fakeProc{out: strings.NewReader("")}
	}
	if p.killed == nil {
		p.killed = make(chan struct{})
	}
	return p, nil
}

func (b *fakeBox) WriteFiles(_ context.Context, _ string, files []sandboxremote.UploadFile) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.written == nil {
		b.written = map[string][]byte{}
	}
	for _, f := range files {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		b.written[f.Path] = data
	}
	return nil
}

func (b *fakeBox) ReadFile(context.Context, string, string, int64) ([]byte, error) { return nil, nil }

func (b *fakeBox) sawSweep() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, a := range b.execs {
		if len(a) > 2 && strings.Contains(a[2], "/proc/") && strings.Contains(a[2], "kill -KILL") {
			return true
		}
	}
	return false
}

func newExec(b Box) *Executor {
	n := 0
	return &Executor{Box: b, ID: "box1", Nonce: func() string { n++; return fmt.Sprintf("n%d", n) }}
}

func TestExecRunsUnderAnEmptyEnvironmentWithTheCapsSet(t *testing.T) {
	box := &fakeBox{answer: func([]string) *fakeProc { return &fakeProc{out: strings.NewReader("hello"), code: 0} }}
	ex := newExec(box)
	facts := ex.Exec(context.Background(), extrun.Plan{
		Path: "/home/u/bin/tool", Args: []string{"--flag", "it's"}, Env: []string{"HOME=/home/u/c"}, Dir: "/home/u/src",
		Limits: extrun.Limits{Wall: 5 * time.Second, StdoutBytes: 1 << 10, StderrBytes: 1 << 10, MemoryBytes: 1 << 30, CPU: 10 * time.Second, FileBytes: 1 << 20},
	})
	if facts.StartErr != "" || facts.ExitCode != 0 || string(facts.Stdout) != "hello" || facts.KillReason != extrun.KillNone {
		t.Fatalf("facts %+v", facts)
	}
	script := box.execs[0][2]
	for _, want := range []string{"ulimit -S -d", "ulimit -S -t 10", "ulimit -S -f", "exec env -i 'OBSERVER_BOX_RUN=n1' 'HOME=/home/u/c' '/home/u/bin/tool' '--flag' 'it'\\''s'"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	if got := facts.Applied[extrun.CapMemory].State; got != extrun.CapBestEffort {
		t.Errorf("memory cap reported as %q, want best effort", got)
	}
}

func TestExecRefusesARelativeProgram(t *testing.T) {
	facts := newExec(&fakeBox{answer: func([]string) *fakeProc { return nil }}).Exec(context.Background(), extrun.Plan{Path: "tool"})
	if facts.StartErr == "" {
		t.Fatal("a program path that is not absolute is not started")
	}
}

func TestExecCutsOutputAtItsCapAndSweeps(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 4096)
	box := &fakeBox{answer: func(argv []string) *fakeProc {
		if strings.Contains(argv[2], "kill -KILL") {
			return nil
		}
		return &fakeProc{out: bytes.NewReader(big), block: nil}
	}}
	facts := newExec(box).Exec(context.Background(), extrun.Plan{Path: "/b/t", Limits: extrun.Limits{Wall: 5 * time.Second, StdoutBytes: 100, StderrBytes: 100}})
	if facts.KillReason != extrun.KillOutputCap || !facts.StdoutTruncated || len(facts.Stdout) != 100 || !box.sawSweep() {
		t.Fatalf("facts %+v sweep=%v", facts, box.sawSweep())
	}
}

func TestExecTimeoutKillsAndSweeps(t *testing.T) {
	box := &fakeBox{answer: func(argv []string) *fakeProc {
		if strings.Contains(argv[2], "kill -KILL") {
			return nil
		}
		return &fakeProc{block: make(chan struct{})}
	}}
	facts := newExec(box).Exec(context.Background(), extrun.Plan{Path: "/b/t", Limits: extrun.Limits{Wall: 80 * time.Millisecond}})
	if facts.KillReason != extrun.KillTimeout || facts.ExitCode != -1 || !box.sawSweep() {
		t.Fatalf("facts %+v sweep=%v", facts, box.sawSweep())
	}
}

func TestExecCapNotAppliedIsNotAStartedProgram(t *testing.T) {
	// The cap-failure word travels on stderr, which the fake box does not model, so
	// the prelude's own stop is checked at the script level.
	s := script(extrun.Plan{Path: "/b/t", Limits: extrun.Limits{MemoryBytes: 1 << 20}}, "m")
	if !strings.Contains(s, "|| { echo 'observer-box: a resource cap could not be applied' >&2; exit 125; }") {
		t.Fatalf("the prelude does not stop a run whose cap failed:\n%s", s)
	}
}

func TestUploadChecksEachDigestInTheBox(t *testing.T) {
	data := []byte("engine bytes")
	sum := sha256Hex(data)
	tool := Tool{BoxPath: "/home/u/bin/tool", Digest: sum, Size: int64(len(data)), Mode: 0o755, Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }}
	for _, tc := range []struct {
		name string
		got  string
		err  error
	}{
		{"the box's copy matches", sum, nil},
		{"the box's copy differs", strings.Repeat("0", 64), ErrDigestMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box := &fakeBox{answer: func(argv []string) *fakeProc {
				if argv[0] == "sha256sum" {
					return &fakeProc{out: strings.NewReader(tc.got + "  /home/u/bin/tool\n")}
				}
				return nil
			}}
			err := Upload(context.Background(), newExec(box), []Tool{tool})
			if !errors.Is(err, tc.err) && !(tc.err == nil && err == nil) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if !bytes.Equal(box.written["/home/u/bin/tool"], data) {
				t.Fatal("the daemon's bytes were written")
			}
		})
	}
}

func TestUploadRefusesAnUncleanBoxPath(t *testing.T) {
	err := Upload(context.Background(), newExec(&fakeBox{answer: func([]string) *fakeProc { return nil }}), []Tool{{BoxPath: "/home/u/../etc/x", Open: func() (io.ReadCloser, error) { return nil, nil }}})
	if err == nil {
		t.Fatal("a path that is not clean is refused")
	}
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
