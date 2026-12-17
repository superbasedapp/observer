package main

import (
	"context"
	"crypto/sha1" //nolint:gosec // npm's legacy shasum, checked only when no sha512 integrity is published
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/secdepdetail"
)

// registry.go reads a package's published versions and downloads one
// release archive, checking its digest against the one the registry
// publishes before anything reads it.

// Caps on registry traffic.
const (
	maxMetadataBytes = 96 << 20
	maxArchiveBytes  = 64 << 20
)

// release is one published version's archive.
type release struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	File    string `json:"file"`
	// Digest is "sha512-<b64>", "sha1-<hex>" or "sha256-<hex>".
	Digest string `json:"digest"`
}

// registryVersions lists every published version with its archive.
func registryVersions(ctx context.Context, h *httpGetter, eco, pkg string) (map[string]release, error) {
	switch eco {
	case "npm":
		return npmVersions(ctx, h, pkg)
	case "PyPI":
		return pypiVersions(ctx, h, pkg)
	}
	return nil, fmt.Errorf("affectedfn: ecosystem %q", eco)
}

func npmVersions(ctx context.Context, h *httpGetter, pkg string) (map[string]release, error) {
	// The abbreviated document carries every version's dist and is far
	// smaller than the full one.
	raw, _, err := h.get(ctx, "https://registry.npmjs.org/"+strings.Replace(url.PathEscape(pkg), "%40", "@", 1), maxMetadataBytes,
		"Accept", "application/vnd.npm.install-v1+json")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Versions map[string]struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
				Shasum    string `json:"shasum"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("affectedfn: npm metadata for %s: %w", pkg, err)
	}
	out := map[string]release{}
	for v, d := range doc.Versions {
		digest := ""
		switch {
		case strings.HasPrefix(d.Dist.Integrity, "sha512-"):
			digest = d.Dist.Integrity
		case d.Dist.Shasum != "":
			digest = "sha1-" + d.Dist.Shasum
		}
		if d.Dist.Tarball == "" || digest == "" {
			continue
		}
		out[v] = release{Version: v, URL: d.Dist.Tarball, File: v + ".tgz", Digest: digest}
	}
	return out, nil
}

func pypiVersions(ctx context.Context, h *httpGetter, pkg string) (map[string]release, error) {
	raw, _, err := h.get(ctx, "https://pypi.org/pypi/"+url.PathEscape(pkg)+"/json", maxMetadataBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Releases map[string][]struct {
			URL         string `json:"url"`
			Filename    string `json:"filename"`
			PackageType string `json:"packagetype"`
			Yanked      bool   `json:"yanked"`
			Digests     struct {
				SHA256 string `json:"sha256"`
			} `json:"digests"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("affectedfn: PyPI metadata for %s: %w", pkg, err)
	}
	out := map[string]release{}
	for v, files := range doc.Releases {
		// A pure-Python wheel first (the code an app imports, laid out as
		// installed), then a tar.gz or zip sdist.
		best, rank := release{}, 0
		for _, f := range files {
			r := 0
			switch {
			case f.Yanked || f.Digests.SHA256 == "":
				continue
			case f.PackageType == "bdist_wheel" && strings.HasSuffix(f.Filename, "-none-any.whl"):
				r = 3
			case f.PackageType == "sdist" && (strings.HasSuffix(f.Filename, ".tar.gz") || strings.HasSuffix(f.Filename, ".zip")):
				r = 2
			case f.PackageType == "bdist_wheel":
				r = 1
			}
			if r > rank {
				best, rank = release{Version: v, URL: f.URL, File: f.Filename, Digest: "sha256-" + f.Digests.SHA256}, r
			}
		}
		if rank > 0 {
			out[v] = best
		}
	}
	return out, nil
}

// pickReleases chooses the releases to compare: the highest fixed version
// the registry publishes, and the highest published version below it in
// the same range. It returns ok false when no pair exists.
func pickReleases(eco string, pairs [][2]string, versions map[string]release) (last, fixed release, ok bool) {
	cmp := secdepdetail.ComparatorFor(eco)
	less := func(a, b string) bool {
		c, ok := cmp(a, b)
		return ok && c < 0
	}
	sort.Slice(pairs, func(i, j int) bool { return less(pairs[j][1], pairs[i][1]) })
	for _, p := range pairs {
		fx, have := versions[p[1]]
		if !have {
			continue
		}
		var best string
		for v := range versions {
			if !less(v, p[1]) || (p[0] != "0" && less(v, p[0])) || isPrerelease(v) {
				continue
			}
			if best == "" || less(best, v) {
				best = v
			}
		}
		if best != "" {
			return versions[best], fx, true
		}
	}
	return release{}, release{}, false
}

// isPrerelease reports a version with a pre-release or dev tail.
func isPrerelease(v string) bool {
	l := strings.ToLower(v)
	return strings.Contains(l, "-") || strings.Contains(l, "dev") || strings.Contains(l, "rc") ||
		strings.Contains(l, "alpha") || strings.Contains(l, "beta") || strings.ContainsAny(l, "ab") && hasDigitAfterLetter(l)
}

// hasDigitAfterLetter catches PEP 440's short forms (1.0a1, 2.0b3).
func hasDigitAfterLetter(v string) bool {
	for i := 1; i < len(v); i++ {
		if (v[i-1] == 'a' || v[i-1] == 'b') && v[i] >= '0' && v[i] <= '9' {
			return true
		}
	}
	return false
}

// downloadRelease fetches r's archive and checks its digest.
func downloadRelease(ctx context.Context, h *httpGetter, r release) ([]byte, error) {
	raw, _, err := h.get(ctx, r.URL, maxArchiveBytes)
	if err != nil {
		return nil, err
	}
	algo, want, _ := strings.Cut(r.Digest, "-")
	var got string
	switch algo {
	case "sha512":
		s := sha512.Sum512(raw)
		got = base64.StdEncoding.EncodeToString(s[:])
	case "sha256":
		s := sha256.Sum256(raw)
		got = hex.EncodeToString(s[:])
	case "sha1":
		s := sha1.Sum(raw) //nolint:gosec // npm's legacy shasum
		got = hex.EncodeToString(s[:])
	default:
		return nil, fmt.Errorf("affectedfn: %s %s: no digest to check", r.File, r.Version)
	}
	if got != want {
		return nil, fmt.Errorf("affectedfn: %s %s: digest does not match the registry's", r.File, r.Version)
	}
	return raw, nil
}
