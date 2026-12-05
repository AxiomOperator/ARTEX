package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AxiomOperator/ARTEX/db"
	"github.com/AxiomOperator/ARTEX/server/perm"
)

// extTestChain is the production auth chain (requireAuth, then requirePerm)
// around a mux with one route per permission, so the extension token is
// checked without a database: the generation is preloaded.
func extTestChain(s *Server) http.Handler {
	mux := newAPIMux()
	ok := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }
	s.handle(mux, "POST /api/traffic/ingest", perm.Extension, ok)
	s.handle(mux, "GET /api/tasks", perm.Authenticated, ok)
	s.handle(mux, "GET /api/settings", perm.Authenticated, ok)
	s.handle(mux, "POST /api/traffic/extension-token", perm.Authenticated, ok)
	s.handle(mux, "GET /api/health", perm.Public, ok)
	return s.requireAuth(s.requirePerm(mux))
}

func extDo(h http.Handler, method, path, tok string) int {
	r := httptest.NewRequest(method, path, strings.NewReader("{}"))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestExtensionTokenOnlyReachesExtensionRoutes(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), extGen: "gen-1", extGenLoaded: true}
	h := extTestChain(s)
	ext, _, err := signExtensionJWT(s.jwtKey, 0, "gen-1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	session, err := signJWTVersion(s.jwtKey, 0)
	if err != nil {
		t.Fatal(err)
	}

	if got := extDo(h, "POST", "/api/traffic/ingest", ext); got != 204 {
		t.Fatalf("extension token on ingest = %d, want 204", got)
	}
	for _, rt := range [][2]string{{"GET", "/api/tasks"}, {"GET", "/api/settings"}, {"POST", "/api/traffic/extension-token"}} {
		if got := extDo(h, rt[0], rt[1], ext); got != 401 {
			t.Errorf("extension token on %s %s = %d, want 401", rt[0], rt[1], got)
		}
	}
	// Session-only checks outside the route table (SSE, approver, ...) all go
	// through sessionOK, which must refuse it too.
	if s.sessionOK(ext) {
		t.Error("sessionOK accepted an extension token")
	}
	// Backward compatibility: a session still works on ingest, and everywhere.
	for _, rt := range [][2]string{{"POST", "/api/traffic/ingest"}, {"GET", "/api/tasks"}} {
		if got := extDo(h, rt[0], rt[1], session); got != 204 {
			t.Errorf("session on %s %s = %d, want 204", rt[0], rt[1], got)
		}
	}
	if got := extDo(h, "POST", "/api/traffic/ingest", ""); got != 401 {
		t.Errorf("no token on ingest = %d, want 401", got)
	}
}

func TestExtensionTokenRevocation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now()
	t.Run("password change", func(t *testing.T) {
		s := &Server{jwtKey: key, extGen: "g", extGenLoaded: true}
		s.applyPasswordVersion(3)
		ext, _, _ := signExtensionJWT(key, 3, "g", now)
		if !s.extensionTokenOK(ext) {
			t.Fatal("token at the current password version refused")
		}
		s.applyPasswordVersion(4)
		if s.extensionTokenOK(ext) {
			t.Fatal("token from before the password change still accepted")
		}
	})
	t.Run("generation", func(t *testing.T) {
		s := &Server{jwtKey: key, extGen: "g1", extGenLoaded: true}
		ext, _, _ := signExtensionJWT(key, 0, "g1", now)
		s.extGen = "g2"
		if s.extensionTokenOK(ext) {
			t.Fatal("token from a revoked generation still accepted")
		}
	})
	t.Run("expired, foreign key, unreadable state", func(t *testing.T) {
		s := &Server{jwtKey: key, extGen: "g", extGenLoaded: true}
		old, _, _ := signExtensionJWT(key, 0, "g", now.Add(-extensionTokenTTL-time.Minute))
		if s.extensionTokenOK(old) {
			t.Fatal("expired token accepted")
		}
		foreign, _, _ := signExtensionJWT([]byte("another-key-another-key-another-k"), 0, "g", now)
		if s.extensionTokenOK(foreign) {
			t.Fatal("token signed with another key accepted")
		}
		fresh, _, _ := signExtensionJWT(key, 0, "g", now)
		s.pwdState.Store(pwdUnreadable)
		if s.extensionTokenOK(fresh) {
			t.Fatal("token accepted while the password version is unreadable")
		}
	})
	t.Run("session token is not an extension token", func(t *testing.T) {
		s := &Server{jwtKey: key, extGen: "g", extGenLoaded: true}
		session, _ := signJWTVersion(key, 0)
		if s.extensionTokenOK(session) {
			t.Fatal("a session token passed as an extension token")
		}
	})
}

// End to end through the real route table: mint with a session, use it on
// ingest, refuse it elsewhere, revoke it explicitly and by a password change.
func TestExtensionTokenEndToEnd(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)

	stamp := time.Now().UnixNano()
	s.authHashKey = fmt.Sprintf("test.password_hash.%d", stamp)
	s.authVersionKey = fmt.Sprintf("test.password_version.%d", stamp)
	s.extGenKey = fmt.Sprintf("test.extension_token_gen.%d", stamp)
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1 OR key=$2 OR key=$3`, s.authHashKey, s.authVersionKey, s.extGenKey)
	}()
	s.setupMu.Lock()
	s.setupToken = "setup-ok"
	s.setupMu.Unlock()
	h := s.Handler()

	call := func(method, path, tok, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	tokenOf := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var out struct {
			Token string `json:"token"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Token == "" {
			t.Fatalf("status=%d body=%s, want a token", w.Code, w.Body.String())
		}
		return out.Token
	}

	session := tokenOf(call("POST", "/api/auth/init", "", `{"password":"correct-horse-1","setup_token":"setup-ok"}`))
	mint := call("POST", "/api/traffic/extension-token", session, "")
	if cc := mint.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("mint Cache-Control = %q, want no-store", cc)
	}
	ext := tokenOf(mint)

	// Ingest authenticates the token; the empty batch may be refused as a bad
	// request, but not as unauthorized.
	if w := call("POST", "/api/traffic/ingest", ext, `{}`); w.Code == 401 || w.Code == 403 {
		t.Fatalf("extension token on ingest = %d %s", w.Code, w.Body.String())
	}
	if w := call("POST", "/api/traffic/ingest", session, `{}`); w.Code == 401 || w.Code == 403 {
		t.Fatalf("session on ingest = %d %s", w.Code, w.Body.String())
	}
	for _, rt := range [][2]string{{"GET", "/api/tasks"}, {"GET", "/api/settings"}, {"POST", "/api/traffic/extension-token"}, {"DELETE", "/api/traffic/extension-token"}, {"GET", "/api/traffic"}} {
		if w := call(rt[0], rt[1], ext, ""); w.Code != 401 {
			t.Errorf("extension token on %s %s = %d, want 401", rt[0], rt[1], w.Code)
		}
	}

	// Explicit revoke.
	if w := call("DELETE", "/api/traffic/extension-token", session, ""); w.Code != 200 {
		t.Fatalf("revoke = %d %s", w.Code, w.Body.String())
	}
	if w := call("POST", "/api/traffic/ingest", ext, `{}`); w.Code != 401 {
		t.Fatalf("revoked extension token on ingest = %d, want 401", w.Code)
	}

	// A password change revokes a token minted before it.
	ext2 := tokenOf(call("POST", "/api/traffic/extension-token", session, ""))
	if w := call("POST", "/api/traffic/ingest", ext2, `{}`); w.Code == 401 {
		t.Fatal("freshly minted token refused")
	}
	if w := call("POST", "/api/auth/change-password", session, `{"old_password":"correct-horse-1","new_password":"correct-horse-2"}`); w.Code != 200 {
		t.Fatalf("change password = %d %s", w.Code, w.Body.String())
	}
	if w := call("POST", "/api/traffic/ingest", ext2, `{}`); w.Code != 401 {
		t.Fatalf("extension token from before the password change on ingest = %d, want 401", w.Code)
	}
}
