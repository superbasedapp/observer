package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// osv.go reads one advisory in OSV form: from the public OSV bucket by id,
// or from a local all.zip export. Only fields the pipeline uses are read.

// osvBucket is the public OSV export bucket (no key, no account).
const osvBucket = "https://osv-vulnerabilities.storage.googleapis.com"

// osvEvent is one range event.
type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// osvAdvisory is the part of an OSV record the pipeline reads.
type osvAdvisory struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Modified  string   `json:"modified"`
	Published string   `json:"published"`
	Withdrawn string   `json:"withdrawn"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string     `json:"type"`
			Events []osvEvent `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity       string   `json:"severity"`
		GitHubReviewed bool     `json:"github_reviewed"`
		CWEIDs         []string `json:"cwe_ids"`
	} `json:"database_specific"`
}

// maxAdvisoryBytes caps one advisory record.
const maxAdvisoryBytes = 2 << 20

var advisoryIDRE = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)

// ecoBucket maps the pipeline's ecosystem names to the bucket's folders.
var ecoBucket = map[string]string{"npm": "npm", "PyPI": "PyPI"}

// fetchAdvisory reads id's record: from zipPath when set, else the bucket.
func fetchAdvisory(ctx context.Context, h *httpGetter, eco, id, zipPath string) (osvAdvisory, []byte, error) {
	if !advisoryIDRE.MatchString(id) {
		return osvAdvisory{}, nil, fmt.Errorf("affectedfn: %q is not a GHSA id", id)
	}
	folder, ok := ecoBucket[eco]
	if !ok {
		return osvAdvisory{}, nil, fmt.Errorf("affectedfn: ecosystem %q (want npm or PyPI)", eco)
	}
	var raw []byte
	var err error
	if zipPath != "" {
		raw, err = advisoryFromZip(zipPath, id)
	} else {
		raw, _, err = h.get(ctx, osvBucket+"/"+folder+"/"+url.PathEscape(id)+".json", maxAdvisoryBytes)
	}
	if err != nil {
		return osvAdvisory{}, nil, err
	}
	var a osvAdvisory
	if err := json.Unmarshal(raw, &a); err != nil {
		return osvAdvisory{}, nil, fmt.Errorf("affectedfn: advisory %s: %w", id, err)
	}
	if a.ID != id {
		return osvAdvisory{}, nil, fmt.Errorf("affectedfn: advisory file names %q, want %s", a.ID, id)
	}
	return a, raw, nil
}

// advisoryFromZip reads one record from a local OSV all.zip.
func advisoryFromZip(zipPath, id string) ([]byte, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("affectedfn: %w", err)
	}
	defer func() { _ = zr.Close() }()
	f, err := zr.Open(id + ".json")
	if err != nil {
		return nil, fmt.Errorf("affectedfn: %s is not in %s: %w", id, zipPath, err)
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxAdvisoryBytes))
}

// packageOf returns the first package the advisory names in eco.
func (a osvAdvisory) packageOf(eco string) (string, error) {
	for _, af := range a.Affected {
		if af.Package.Ecosystem == eco && af.Package.Name != "" {
			return af.Package.Name, nil
		}
	}
	return "", fmt.Errorf("affectedfn: %s affects no %s package", a.ID, eco)
}

// fixedVersions lists the advisory's fixed events for pkg, with each
// range's introduced version.
func (a osvAdvisory) fixedVersions(eco, pkg string) (pairs [][2]string) {
	for _, af := range a.Affected {
		if af.Package.Ecosystem != eco || af.Package.Name != pkg {
			continue
		}
		for _, r := range af.Ranges {
			if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
				continue
			}
			intro := "0"
			for _, e := range r.Events {
				switch {
				case e.Introduced != "":
					intro = e.Introduced
				case e.Fixed != "":
					pairs = append(pairs, [2]string{intro, e.Fixed})
				}
			}
		}
	}
	return pairs
}

// fixCommitRE matches a GitHub commit link, directly or inside a pull
// request.
var fixCommitRE = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})(?:[#?/].*)?$`)

// fixCommit is one linked fix commit.
type fixCommit struct {
	Repo string `json:"repo"`
	SHA  string `json:"sha"`
}

// String is the record's "<repository URL>@<sha>" spelling.
func (c fixCommit) String() string { return c.Repo + "@" + c.SHA }

// fixCommits returns the advisory's linked commits, at most limit, the FIX
// references first.
func (a osvAdvisory) fixCommits(limit int) []fixCommit {
	var out []fixCommit
	seen := map[string]bool{}
	for _, pass := range []bool{true, false} {
		for _, r := range a.References {
			if (r.Type == "FIX") != pass {
				continue
			}
			m := fixCommitRE.FindStringSubmatch(r.URL)
			if m == nil {
				continue
			}
			c := fixCommit{Repo: "https://github.com/" + m[1] + "/" + strings.TrimSuffix(m[2], ".git"), SHA: m[3]}
			if !seen[c.String()] && len(out) < limit {
				seen[c.String()] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// httpGetter is the pipeline's one HTTP client: https only, no redirect to
// another scheme, a size cap per body, and a count of bytes fetched for the
// cost report.
type httpGetter struct {
	client  *http.Client
	fetched int64
}

func newHTTPGetter() *httpGetter {
	return &httpGetter{client: &http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) > 5 {
				return fmt.Errorf("affectedfn: refused redirect to %s", req.URL.Redacted())
			}
			return nil
		},
	}}
}

// get fetches u (https only), refusing a body over limit bytes.
func (h *httpGetter) get(ctx context.Context, u string, limit int64, headers ...string) ([]byte, http.Header, error) {
	pu, err := url.Parse(u)
	if err != nil || pu.Scheme != "https" {
		return nil, nil, fmt.Errorf("affectedfn: refused non-https URL %q", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("affectedfn: %w", err)
	}
	req.Header.Set("User-Agent", "superbased-affectedfn")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("affectedfn: GET %s: %w", pu.Redacted(), err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("affectedfn: GET %s: %s", pu.Redacted(), resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	h.fetched += int64(len(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("affectedfn: GET %s: %w", pu.Redacted(), err)
	}
	if int64(len(raw)) > limit {
		return nil, nil, fmt.Errorf("affectedfn: GET %s: body over %d bytes", pu.Redacted(), limit)
	}
	return bytes.Clone(raw), resp.Header, nil
}
