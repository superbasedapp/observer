package cloudclient

import (
	"errors"
	"net/http"
	"testing"
)

// TestSignRequestOnlyForTheBaseURL: the device credential is only ever
// attached to a request addressed to the configured cloud base URL.
func TestSignRequestOnlyForTheBaseURL(t *testing.T) {
	c := &Client{baseURL: "https://cloud.example.com"}
	for _, u := range []string{
		"https://evil.example.com/v1/relay/pull",
		"https://cloud.example.com.evil.test/v1/relay/pull",
		"https://cloud.example.com",
		"http://cloud.example.com/v1/relay/pull",
	} {
		req, _ := http.NewRequest(http.MethodPost, u, nil)
		if err := c.SignRequest(req, nil); !errors.Is(err, ErrRelayRequestURL) {
			t.Errorf("SignRequest(%s) = %v", u, err)
		}
		if req.Header.Get("Authorization") != "" {
			t.Errorf("%s carries a credential", u)
		}
	}
}
