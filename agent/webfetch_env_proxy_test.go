package agent

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AxiomOperator/ARTEX/sandbox"
)

// In sandbox mode an HTTP(S)_PROXY from the panel environment would be handed
// the target name by Norma's default transport, unpinned. Even when that proxy
// sits inside the task scope (127.0.0.1/32 here), WebFetch must refuse without
// contacting it.
func TestSandboxWebFetchRefusesEnvironmentProxy(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	var hits atomic.Int32
	envProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("via env proxy " + r.URL.Host))
	}))
	t.Cleanup(envProxy.Close)
	t.Setenv("HTTP_PROXY", envProxy.URL)
	t.Setenv("HTTPS_PROXY", envProxy.URL)
	t.Setenv("NO_PROXY", "")

	text, isErr := callWebFetch(t, sandboxRedirectCtx(), "", "http://allowed.example/start")
	if !isErr || !strings.Contains(text, "HTTP_PROXY/HTTPS_PROXY is set in the panel environment") {
		t.Fatalf("want the environment-proxy refusal, got isError=%v text=%q", isErr, text)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the environment proxy was contacted %d time(s)", n)
	}

	// Without the environment proxy the same call is not refused for that reason.
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	if !panelEnvProxySet() {
		text, _ = callWebFetch(t, sandboxRedirectCtx(), "", "http://allowed.example/start")
		if strings.Contains(text, "panel environment") {
			t.Fatalf("refused for the environment proxy after it was unset: %q", text)
		}
	}
}
