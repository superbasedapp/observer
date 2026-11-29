package efficacy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// maxFetchBytes caps a fetched corpus file (the largest manifest today is
// about 24 MB).
const maxFetchBytes = 64 << 20

// Fetch downloads a fetch-only corpus's data file into the corpus tree and
// checks it against the sidecar's size and SHA-256 before writing it. A file
// that does not match is refused and nothing is written. It follows no
// redirect: the manifest's URL is the pinned address.
func Fetch(ctx context.Context, client *http.Client, root string, c Corpus) error {
	m := c.Manifest
	if m.Redistribution != RedistFetch {
		return fmt.Errorf("efficacy.Fetch %s: not a fetch corpus", c.Path)
	}
	if client == nil {
		client = &http.Client{
			Timeout:       5 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.URL, nil)
	if err != nil {
		return fmt.Errorf("efficacy.Fetch %s: %w", c.Path, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("efficacy.Fetch %s: %w", c.Path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("efficacy.Fetch %s: status %d", c.Path, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
	if err != nil {
		return fmt.Errorf("efficacy.Fetch %s: %w", c.Path, err)
	}
	if len(raw) > maxFetchBytes {
		return fmt.Errorf("efficacy.Fetch %s: over %d bytes", c.Path, maxFetchBytes)
	}
	if got := SHA256Hex(raw); got != m.SHA256 {
		return fmt.Errorf("efficacy.Fetch %s: sha256 %s, sidecar says %s (the source changed; refusing it)", c.Path, got, m.SHA256)
	}
	if int64(len(raw)) != m.Bytes {
		return errors.New("efficacy.Fetch " + c.Path + ": size differs from the sidecar")
	}
	dst := filepath.Join(root, filepath.FromSlash(c.Path))
	tmp := dst + ".part"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("efficacy.Fetch %s: %w", c.Path, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("efficacy.Fetch %s: %w", c.Path, err)
	}
	return nil
}
