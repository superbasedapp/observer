package secsurfacenet

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secsurface"
)

// The Cert Spotter API this lane asks, with the person's own key.
const (
	certSpotterHost  = "api.certspotter.com"
	certSpotterPages = 20
	certSpotterMax   = 4 << 20
)

type certSpotterIssuance struct {
	ID       string   `json:"id"`
	DNSNames []string `json:"dns_names"`
}

// certSpotterNames pages through the domain's issuances (at most
// certSpotterPages pages) and returns the names under the domain.
func certSpotterNames(ctx context.Context, domain, key string) ([]string, bool, error) {
	if key == "" {
		return nil, false, fmt.Errorf("no Cert Spotter key is set")
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         fixedHostDial("https://"+certSpotterHost+"/v1/issuances", http.ProxyFromEnvironment),
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: RequestTimeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	seen := map[string]bool{}
	var names []string
	after := ""
	for page := 0; page < certSpotterPages; page++ {
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
		if after != "" {
			q.Set("after", after)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+certSpotterHost+"/v1/issuances?"+q.Encode(), nil)
		if err != nil {
			return nil, false, err
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("User-Agent", secsurface.UserAgent)
		res, err := client.Do(req)
		if err != nil {
			return names, false, fmt.Errorf("Cert Spotter did not answer: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, certSpotterMax))
		_ = res.Body.Close()
		if err != nil {
			return names, false, err
		}
		if res.StatusCode != http.StatusOK {
			return names, false, fmt.Errorf("Cert Spotter answered %s", res.Status)
		}
		var iss []certSpotterIssuance
		if err := json.Unmarshal(body, &iss); err != nil {
			return names, false, fmt.Errorf("Cert Spotter's answer could not be read: %w", err)
		}
		if len(iss) == 0 {
			return names, false, nil
		}
		for _, i := range iss {
			for _, n := range i.DNSNames {
				if h, err := secsurface.ValidateHost(trimWildcard(n), domain); err == nil && !seen[h] {
					seen[h] = true
					names = append(names, h)
				}
			}
		}
		after = iss[len(iss)-1].ID
	}
	return names, true, nil
}

func trimWildcard(n string) string {
	if len(n) > 2 && n[:2] == "*." {
		return n[2:]
	}
	return n
}
