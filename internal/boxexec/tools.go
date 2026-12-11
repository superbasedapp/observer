package boxexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/marmutapp/superbased-observer/internal/extrun"
	"github.com/marmutapp/superbased-observer/internal/integration"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/toolresolve"
)

// PartBytes is the most one uploaded part carries: a wire client packs files in
// batches of its own size and a node bounds one file, so a file over this goes in
// parts and is joined in the box.
const PartBytes = 48 << 20

// Tool is one program (or data file) the daemon puts in the box: its bytes are
// the daemon's own verified copy, and Digest is the sha256 the daemon verified
// them against (the engine pin, the rule pack digest). The box's copy is hashed
// after the upload and must match.
type Tool struct {
	// BoxPath is the absolute path in the box.
	BoxPath string
	// Digest is the lowercase hex sha256 of the bytes.
	Digest string
	// Size is the byte count.
	Size int64
	// Mode is the file mode (0o755 for a program).
	Mode uint32
	// Open returns the bytes (called once per upload, and again per part).
	Open func() (io.ReadCloser, error)
}

// ErrDigestMismatch: the box's copy of an uploaded file is not the daemon's.
var ErrDigestMismatch = errors.New("boxexec: a file in the box does not match the digest the daemon uploaded")

// Upload writes the files into the box and checks each one's sha256 there. The
// directories are made first, the small files go together (the client packs them
// in tar batches), a file over PartBytes goes in parts joined in the box, and the
// digests of every file with one are read back in as few calls as possible.
func Upload(ctx context.Context, ex *Executor, files []Tool) error {
	dirs := map[string]bool{}
	for _, f := range files {
		if !path.IsAbs(f.BoxPath) || path.Clean(f.BoxPath) != f.BoxPath {
			return fmt.Errorf("boxexec: %q is not a clean absolute path", f.BoxPath)
		}
		dirs[path.Dir(f.BoxPath)] = true
	}
	if len(dirs) > 0 {
		argv := []string{"mkdir", "-p", "--"}
		for d := range dirs {
			argv = append(argv, d)
		}
		if out, code, err := ex.Output(ctx, argv, 2048); err != nil || code != 0 {
			return fmt.Errorf("boxexec: the box could not make a directory: %s", oneLine(string(out)))
		}
	}
	var small []sandboxremote.UploadFile
	var opened []io.Closer
	defer func() {
		for _, c := range opened {
			_ = c.Close()
		}
	}()
	for _, f := range files {
		if f.Size > PartBytes {
			if err := uploadParts(ctx, ex, f); err != nil {
				return err
			}
			continue
		}
		f := f
		small = append(small, sandboxremote.UploadFile{
			Path: f.BoxPath, Mode: f.Mode, Size: f.Size,
			Open: func() (io.ReadCloser, error) {
				rc, err := f.Open()
				if err == nil {
					opened = append(opened, rc)
				}
				return rc, err
			},
		})
	}
	if len(small) > 0 {
		if err := ex.Box.WriteFiles(ctx, ex.ID, small); err != nil {
			return fmt.Errorf("boxexec: upload: %w", err)
		}
	}
	return verifyDigests(ctx, ex, files)
}

// verifyDigests hashes every file that has a digest in the box and compares.
func verifyDigests(ctx context.Context, ex *Executor, files []Tool) error {
	want := map[string]string{}
	var paths []string
	for _, f := range files {
		if f.Digest != "" {
			want[f.BoxPath] = f.Digest
			paths = append(paths, f.BoxPath)
		}
	}
	const chunk = 100
	for len(paths) > 0 {
		n := min(chunk, len(paths))
		out, code, err := ex.Output(ctx, append([]string{"sha256sum", "--"}, paths[:n]...), 1<<20)
		if err != nil || code != 0 {
			return fmt.Errorf("boxexec: hash the uploaded files in the box: exit %d", code)
		}
		got := map[string]string{}
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.SplitN(strings.TrimSpace(line), " ", 2)
			if len(f) == 2 {
				got[strings.TrimSpace(strings.TrimPrefix(f[1], "*"))] = strings.ToLower(f[0])
			}
		}
		for _, p := range paths[:n] {
			if got[p] != want[p] {
				return fmt.Errorf("%w: %s", ErrDigestMismatch, path.Base(p))
			}
		}
		paths = paths[n:]
	}
	return nil
}

// uploadParts uploads one large file as parts and joins them in the box.
func uploadParts(ctx context.Context, ex *Executor, f Tool) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	var parts []string
	remaining := f.Size
	for i := 0; remaining > 0; i++ {
		n := min(remaining, int64(PartBytes))
		p := fmt.Sprintf("%s.part-%03d", f.BoxPath, i)
		lr := io.LimitReader(rc, n)
		err := ex.Box.WriteFiles(ctx, ex.ID, []sandboxremote.UploadFile{{
			Path: p, Mode: 0o600, Size: n, Open: func() (io.ReadCloser, error) { return io.NopCloser(lr), nil },
		}})
		if err != nil {
			return fmt.Errorf("boxexec: upload a part of %s: %w", path.Base(f.BoxPath), err)
		}
		parts = append(parts, p)
		remaining -= n
	}
	argv := []string{"/bin/sh", "-c", `out=$1; shift; cat -- "$@" > "$out" && rm -f -- "$@" && chmod "$MODE" "$out"`, "sh", f.BoxPath}
	argv = append(argv, parts...)
	// The mode is passed through the command's environment, not the argument list.
	proc, err := ex.Box.Exec(ctx, ex.ID, sandboxremote.ExecSpec{Argv: argv, Env: map[string]string{"MODE": fmt.Sprintf("%o", f.Mode&0o7777)}})
	if err != nil {
		return err
	}
	defer func() { _ = proc.Close() }()
	out, _ := io.ReadAll(io.LimitReader(proc, 2048))
	code, err := proc.Wait(ctx)
	if err != nil || code != 0 {
		return fmt.Errorf("boxexec: joining the parts of %s failed (exit %d): %s", path.Base(f.BoxPath), code, oneLine(string(out)))
	}
	return nil
}

// hashInBox returns the sha256 of a file in the box.
func (e *Executor) hashInBox(ctx context.Context, p string) (string, error) {
	out, code, err := e.Output(ctx, []string{"sha256sum", "--", p}, 4096)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("sha256sum exited %d", code)
	}
	f := strings.Fields(string(out))
	if len(f) == 0 || len(f[0]) != sha256.Size*2 {
		return "", errors.New("sha256sum answered something else")
	}
	if _, err := hex.DecodeString(f[0]); err != nil {
		return "", errors.New("sha256sum answered something else")
	}
	return strings.ToLower(f[0]), nil
}

// RunnerSet is the extrun.Runner of one box and the programs it can resolve.
type RunnerSet struct {
	Ex *Executor
	// Tools are the files the daemon uploaded, by box path.
	tools map[string]Tool
	// System maps a program name to its path in the box image (git).
	system map[string]string

	mu   sync.Mutex
	sums map[string]string
}

// NewRunner builds the runner over the executor. tools are the daemon's uploaded
// programs; system names programs the box image carries ("git": "/usr/bin/git").
// The daemon's own environment is never readable through the runner (Getenv says
// nothing is set), so nothing of it can reach a program in the box.
func NewRunner(ex *Executor, tools []Tool, system map[string]string) (*extrun.Runner, *RunnerSet) {
	set := &RunnerSet{Ex: ex, tools: map[string]Tool{}, system: system, sums: map[string]string{}}
	for _, t := range tools {
		set.tools[t.BoxPath] = t
	}
	return set.Runner(nil), set
}

// Runner builds a runner over the set's executor; prov, when set, is the
// isolation provider that wraps each plan (see Provider).
func (s *RunnerSet) Runner(prov extrun.IsolationProvider) *extrun.Runner {
	return &extrun.Runner{
		GOOS:      "linux",
		Resolve:   s.resolve,
		Inspect:   s.inspect,
		Hash:      s.hash,
		Getenv:    func(string) (string, bool) { return "", false },
		Exec:      s.Ex,
		Isolation: prov,
	}
}

// Provider is the extrun.IsolationProvider of a box: the box IS the isolation,
// so Wrap returns the plan as it is and the run record names the box. A driver
// that asks for an isolated runner and gets this one reads its run as isolated
// (and says the box, not "ran with network access").
type Provider struct{ Label string }

// Name is the isolation named on the run record.
func (p Provider) Name() string {
	if p.Label == "" {
		return "remote_box"
	}
	return p.Label
}

// Wrap returns the plan unchanged: its path is already the box path.
func (Provider) Wrap(_ context.Context, plan extrun.Plan) (extrun.Plan, error) { return plan, nil }

func (s *RunnerSet) resolve(spec integration.BinaryResolveSpec) toolresolve.Resolution {
	if len(spec.Names.Unix) == 0 {
		return toolresolve.Resolution{Verdict: toolresolve.VerdictNotFound}
	}
	name := spec.Names.Unix[0]
	for p := range s.tools {
		if path.Base(p) == name {
			return toolresolve.Resolution{Verdict: toolresolve.VerdictOK, Bin: p}
		}
	}
	if p, ok := s.system[name]; ok {
		return toolresolve.Resolution{Verdict: toolresolve.VerdictOK, Bin: p}
	}
	return toolresolve.Resolution{Verdict: toolresolve.VerdictNotFound}
}

// inspect: an uploaded tool is a regular file at its own path (the upload and
// its hash were checked); a system program is asked of the box.
func (s *RunnerSet) inspect(p string) (extrun.FileFacts, error) {
	if _, ok := s.tools[p]; ok {
		return extrun.FileFacts{Exists: true, Real: p, Regular: true}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, code, err := s.Ex.Output(ctx, []string{"/bin/sh", "-c", `p=$1; if [ ! -e "$p" ]; then echo missing; exit 0; fi; l=no; [ -L "$p" ] && l=yes; r=$(readlink -f -- "$p"); f=no; [ -f "$r" ] && f=yes; echo "$l $f $r"`, "sh", p}, 4096)
	if err != nil || code != 0 {
		return extrun.FileFacts{}, fmt.Errorf("the box could not inspect %s", path.Base(p))
	}
	line := strings.TrimSpace(string(out))
	if line == "missing" {
		return extrun.FileFacts{}, nil
	}
	f := strings.SplitN(line, " ", 3)
	if len(f) != 3 {
		return extrun.FileFacts{}, errors.New("the box answered something else")
	}
	return extrun.FileFacts{Exists: true, Symlink: f[0] == "yes", Regular: f[1] == "yes", Real: f[2]}, nil
}

// hash: an uploaded tool's digest is the daemon's (the upload checked it in the
// box); a system program is hashed in the box, cached per path.
func (s *RunnerSet) hash(p string) (string, error) {
	if t, ok := s.tools[p]; ok && t.Digest != "" {
		return t.Digest, nil
	}
	s.mu.Lock()
	if v, ok := s.sums[p]; ok {
		s.mu.Unlock()
		return v, nil
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	sum, err := s.Ex.hashInBox(ctx, p)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.sums[p] = sum
	s.mu.Unlock()
	return sum, nil
}
