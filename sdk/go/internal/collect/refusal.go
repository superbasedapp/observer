package collect

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// LogsQuotaCode is the gateway's 429 code when the organization's logs used
// their share of the monthly allowance (contract export_refusals).
const LogsQuotaCode = "planea_logs_quota_exceeded"

// DefaultPause is how long logs pause when the refusal names no time.
const DefaultPause = time.Hour

// ErrorCode is the "error" field of a JSON refusal body ("" otherwise).
func ErrorCode(body []byte) string {
	var obj struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	return obj.Error
}

// IsLogsQuota reports whether an answer is the logs share refusal.
func IsLogsQuota(status int, body []byte) bool {
	return status == http.StatusTooManyRequests && ErrorCode(body) == LogsQuotaCode
}

// PauseFor is how long logs pause after the logs share refusal: the
// Retry-After seconds, else until the body's quota.resets_at, else
// DefaultPause.
func PauseFor(header http.Header, body []byte, now time.Time) time.Duration {
	if header != nil {
		if v := strings.TrimSpace(header.Get("Retry-After")); v != "" && strings.Trim(v, "0123456789") == "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 && n < int64(1<<62)/int64(time.Second) {
				return time.Duration(n) * time.Second
			}
		}
	}
	var obj struct {
		Quota struct {
			ResetsAt string `json:"resets_at"`
		} `json:"quota"`
	}
	if json.Unmarshal(body, &obj) == nil && obj.Quota.ResetsAt != "" {
		if at, err := time.Parse(time.RFC3339, obj.Quota.ResetsAt); err == nil && at.After(now) {
			return at.Sub(now)
		}
	}
	return DefaultPause
}
