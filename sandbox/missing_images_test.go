package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// A Compose install that skipped the build-only profile has no worker or proxy
// image: the backend must say so, the health response must carry it, and
// container creation must name the missing image and the build command.
func TestDockerMissingImages(t *testing.T) {
	present := map[string]bool{"artex-worker:local": true}
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/images/") && strings.HasSuffix(r.URL.Path, "/json"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/images/"), "/json")
			if present[name] {
				_, _ = w.Write([]byte(`{"Id":"sha256:x"}`))
				return
			}
			http.Error(w, `{"message":"No such image: `+name+`"}`, http.StatusNotFound)
		case r.URL.Path == "/containers/create":
			http.Error(w, `{"message":"No such image: artex-egress-proxy:local"}`, http.StatusNotFound)
		case r.URL.Path == "/_ping":
			_, _ = w.Write([]byte("OK"))
		default:
			http.Error(w, "unexpected "+r.URL.Path, http.StatusInternalServerError)
		}
	}))
	b.cfg.WorkerImage, b.cfg.ProxyImage = "artex-worker:local", "artex-egress-proxy:local"

	if got := b.MissingImages(context.Background()); !slices.Equal(got, []string{"artex-egress-proxy:local"}) {
		t.Fatalf("MissingImages = %v, want only the proxy image", got)
	}

	_, err := b.createContainer(context.Background(), "artex-egress-1", map[string]any{"Image": "artex-egress-proxy:local"})
	if err == nil || !strings.Contains(err.Error(), `image "artex-egress-proxy:local" is missing`) || !strings.Contains(err.Error(), BuildImagesHint) {
		t.Fatalf("createContainer error = %v, want the missing image and %q", err, BuildImagesHint)
	}

	rs, err := NewRunnerServer(strings.Repeat("t", MinRunnerTokenLen), "v", b)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+strings.Repeat("t", MinRunnerTokenLen))
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	var h HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &h); err != nil {
		t.Fatalf("health body %q: %v", rec.Body.String(), err)
	}
	if rec.Code != http.StatusOK || !h.OK || !slices.Equal(h.MissingImages, []string{"artex-egress-proxy:local"}) {
		t.Fatalf("health = %d %+v, want 200 ok with the missing proxy image", rec.Code, h)
	}
}

func TestDockerMissingImagesRegistryReference(t *testing.T) {
	var paths []string
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RawPath+"|"+r.URL.Path)
		http.Error(w, `{"message":"No such image"}`, http.StatusNotFound)
	}))
	b.cfg.WorkerImage, b.cfg.ProxyImage = "ghcr.io/baarai/artex-worker:0.7.1", "bad image?x"
	got := b.MissingImages(context.Background())
	if !slices.Equal(got, []string{"ghcr.io/baarai/artex-worker:0.7.1"}) {
		t.Fatalf("MissingImages = %v", got)
	}
	if len(paths) != 1 || paths[0] != "|/images/ghcr.io/baarai/artex-worker:0.7.1/json" {
		t.Fatalf("requested %v, want the raw registry path only (an unsafe reference is skipped)", paths)
	}
}
