package admission

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/testsupport/publictree"
)

// TestWebRateWindowMatchesGo pins the policy form's rate window bound
// (web2 vocab.ts ADMISSION_RATE_MAX_WINDOW_SECONDS, which the form clamps
// to) to MaxRateWindowSeconds, the bound publish enforces (v1.49 round 3, r2
// admission review S3).
func TestWebRateWindowMatchesGo(t *testing.T) {
	t.Parallel()
	publictree.Skip(t, "web2/src/pages/policyforms/vocab.ts")
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "web2", "src", "pages", "policyforms", "vocab.ts"))
	if err != nil {
		t.Fatalf("read vocab.ts: %v", err)
	}
	m := regexp.MustCompile(`export const ADMISSION_RATE_MAX_WINDOW_SECONDS = (\d+);`).FindSubmatch(src)
	if m == nil {
		t.Fatal("ADMISSION_RATE_MAX_WINDOW_SECONDS not found in vocab.ts")
	}
	if got, _ := strconv.Atoi(string(m[1])); got != MaxRateWindowSeconds {
		t.Errorf("web2 ADMISSION_RATE_MAX_WINDOW_SECONDS = %d, Go MaxRateWindowSeconds = %d", got, MaxRateWindowSeconds)
	}
}
