package ghidra

import (
	"os"
	"sync"
	"testing"
)

// The panel scrubs ARTEX_GHIDRA_API_KEY from its environment after startup; a
// key captured before the scrub must still authenticate later clients.
func TestFromEnvUsesKeyCapturedBeforeScrub(t *testing.T) {
	apiKeyOnce, apiKey = sync.Once{}, ""
	t.Cleanup(func() { apiKeyOnce, apiKey = sync.Once{}, "" })
	t.Setenv("ARTEX_GHIDRA_URL", "http://ghidra.invalid:9090")
	t.Setenv("ARTEX_GHIDRA_API_KEY", "captured-key")
	CaptureAPIKey()
	os.Unsetenv("ARTEX_GHIDRA_API_KEY")
	if c := FromEnv(); c.apiKey != "captured-key" {
		t.Fatalf("FromEnv lost the captured key: %q", c.apiKey)
	}
}
