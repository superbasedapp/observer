package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

// layout is one mirror's file names.
type layout struct {
	base      string
	root      func(version int64) string
	timestamp string
	snapshot  func(version int64) string
	targets   func(version int64) string
	target    func(name, sha256 string) string
}

var layouts = map[string]layout{
	"cdn": {
		base:      tuf.DefaultMirror,
		root:      func(v int64) string { return strconv.FormatInt(v, 10) + ".root.json" },
		timestamp: "timestamp.json",
		snapshot:  func(v int64) string { return strconv.FormatInt(v, 10) + ".snapshot.json" },
		targets:   func(v int64) string { return strconv.FormatInt(v, 10) + ".targets.json" },
		target:    func(name, sum string) string { return "targets/" + sum + "." + name },
	},
	"github": {
		base:      "https://raw.githubusercontent.com/sigstore/root-signing/main",
		root:      func(int64) string { return "metadata/root.json" },
		timestamp: "metadata/timestamp.json",
		snapshot:  func(int64) string { return "metadata/snapshot.json" },
		targets:   func(int64) string { return "metadata/targets.json" },
		target:    func(name, _ string) string { return "targets/" + name },
	},
}

const npmKeysURL = "https://registry.npmjs.org/-/npm/v1/keys"

func main() {
	mirror := flag.String("mirror", "cdn", "where to read the signed metadata: cdn or github")
	out := flag.String("out", "internal/secattest", "directory to write trusted_root.json and npm_keys.json")
	flag.Parse()
	l, ok := layouts[*mirror]
	if !ok {
		fmt.Fprintln(os.Stderr, "secattestroot: -mirror must be cdn or github")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := run(ctx, l, *out); err != nil {
		fmt.Fprintln(os.Stderr, "secattestroot:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, l layout, out string) error {
	tm, err := trustedmetadata.New(tuf.DefaultRoot())
	if err != nil {
		return fmt.Errorf("embedded TUF root: %w", err)
	}
	// Walk forward through newer roots while the mirror has them.
	for {
		next := tm.Root.Signed.Version + 1
		b, status, err := get(ctx, l.base+"/"+l.root(next))
		if err != nil {
			return err
		}
		if status == http.StatusNotFound {
			break
		}
		var probe struct {
			Signed struct {
				Version int64 `json:"version"`
			} `json:"signed"`
		}
		if json.Unmarshal(b, &probe) != nil || probe.Signed.Version <= tm.Root.Signed.Version {
			break
		}
		if probe.Signed.Version != next {
			return fmt.Errorf("the mirror's root is version %d, more than one step past the embedded %d: update sigstore-go first", probe.Signed.Version, tm.Root.Signed.Version)
		}
		if _, err := tm.UpdateRoot(b); err != nil {
			return fmt.Errorf("root %d: %w", next, err)
		}
	}
	ts, err := fetch(ctx, l.base+"/"+l.timestamp)
	if err != nil {
		return err
	}
	if _, err := tm.UpdateTimestamp(ts); err != nil {
		return fmt.Errorf("timestamp: %w", err)
	}
	snap, err := fetch(ctx, l.base+"/"+l.snapshot(tm.Timestamp.Signed.Meta["snapshot.json"].Version))
	if err != nil {
		return err
	}
	if _, err := tm.UpdateSnapshot(snap, false); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	tgt, err := fetch(ctx, l.base+"/"+l.targets(tm.Snapshot.Signed.Meta["targets.json"].Version))
	if err != nil {
		return err
	}
	targets, err := tm.UpdateTargets(tgt)
	if err != nil {
		return fmt.Errorf("targets: %w", err)
	}
	info, ok := targets.Signed.Targets["trusted_root.json"]
	if !ok {
		return errors.New("the signed targets list has no trusted_root.json")
	}
	trustedRoot, err := fetch(ctx, l.base+"/"+l.target("trusted_root.json", info.Hashes["sha256"].String()))
	if err != nil {
		return err
	}
	if err := info.VerifyLengthHashes(trustedRoot); err != nil {
		return fmt.Errorf("trusted_root.json does not match the signed targets list: %w", err)
	}
	if _, err := root.NewTrustedRootFromJSON(trustedRoot); err != nil {
		return fmt.Errorf("trusted_root.json does not parse: %w", err)
	}
	keys, err := fetch(ctx, npmKeysURL)
	if err != nil {
		return err
	}
	var kd struct {
		Keys []struct {
			KeyID string `json:"keyid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(keys, &kd); err != nil || len(kd.Keys) == 0 {
		return errors.New("npm's keys document has no keys")
	}
	if err := os.WriteFile(filepath.Join(out, "trusted_root.json"), trustedRoot, 0o644); err != nil { //nolint:gosec // a source file in the repository
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "npm_keys.json"), keys, 0o644); err != nil { //nolint:gosec // a source file in the repository
		return err
	}
	fmt.Printf("trusted_root.json: TUF root %d, targets %d, %d bytes\nnpm_keys.json: %d keys\n",
		tm.Root.Signed.Version, targets.Signed.Version, len(trustedRoot), len(kd.Keys))
	return nil
}

func fetch(ctx context.Context, url string) ([]byte, error) {
	b, status, err := get(ctx, url)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, status)
	}
	return b, nil
}

func get(ctx context.Context, url string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("GET %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}
