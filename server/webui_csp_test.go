package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func TestInlineScriptHashes(t *testing.T) {
	doc := "<!DOCTYPE html><html><head>" +
		`<script src="/_next/static/chunks/main.js" async=""></script>` +
		`<script>(function(){document.documentElement.dataset.x="a&amp;b<\/b>"})();</script>` +
		"</head><body>" +
		`<SCRIPT type="module">self.__next_f.push([1,"x"])` + "\r\n" + `</SCRIPT>` +
		`<script>(function(){document.documentElement.dataset.x="a&amp;b<\/b>"})();</script>` +
		`<script id="__data" type="application/json">{"k":1}</script>` +
		`<script></script>` +
		"</body></html>"
	got := inlineScriptHashes([]byte(doc))
	want := []string{
		// Raw text: the entity stays undecoded, as the browser hashes it.
		cspHash(`(function(){document.documentElement.dataset.x="a&amp;b<\/b>"})();`),
		// CRLF is normalized to LF before hashing, as the HTML parser does.
		cspHash(`self.__next_f.push([1,"x"])` + "\n"),
		cspHash(`{"k":1}`),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("hashes = %v\nwant    %v", got, want)
	}
}

func TestDocumentCSPKeepsOtherDirectives(t *testing.T) {
	h := cspHash("x")
	got := documentCSP([]string{h})
	for _, d := range []string{"frame-ancestors 'self'", "img-src 'self' data: blob:", "connect-src 'self'",
		"object-src 'none'", "base-uri 'self'", "form-action 'self'", "script-src 'self' " + h + ";"} {
		if !strings.Contains(got, d) {
			t.Errorf("document CSP %q lacks %q", got, d)
		}
	}
	if strings.Count(got, "script-src") != 1 {
		t.Errorf("document CSP %q has more than one script-src", got)
	}
	if documentCSP(nil) != consoleCSP {
		t.Errorf("a document without inline scripts must keep the strict policy")
	}
}

func TestConsoleCSPScriptSrcIsStrict(t *testing.T) {
	if !strings.Contains(consoleCSP, "script-src 'self';") {
		t.Fatalf("consoleCSP %q lacks script-src 'self'", consoleCSP)
	}
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "strict-dynamic", "*"} {
		if strings.Contains(consoleCSP, bad) {
			t.Errorf("consoleCSP %q contains %q", consoleCSP, bad)
		}
	}
}

// The policy on the wire: an embedded console document lists its own inline
// scripts; every other response, assets and API JSON included, keeps
// script-src 'self'.
func TestWebUIDocumentCSPOnTheWire(t *testing.T) {
	boot := `(function(){try{document.documentElement.setAttribute("data-theme-mode","dark")}catch(e){}})();`
	page := "<!DOCTYPE html><html><head><script>" + boot + `</script><script src="/_next/static/chunks/a.js"></script></head><body></body></html>`
	fsys := fstest.MapFS{
		"csp-test/index.html":                    {Data: []byte(page)},
		"csp-test/_next/static/chunks/a.js":      {Data: []byte("console.log(1)")},
		"csp-test/_next/static/chunks/data.json": {Data: []byte(`{"a":1}`)},
	}
	s := &Server{}
	h := s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, 200, map[string]string{"ok": "1"})
			return
		}
		if !serveWebAsset(w, r, fsys, strings.TrimPrefix(r.URL.Path, "/"), false) {
			http.NotFound(w, r)
		}
	}))
	get := func(p string) string {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", p, rec.Code)
		}
		return rec.Header().Get("Content-Security-Policy")
	}

	doc := get("/csp-test/index.html")
	if want := documentCSP([]string{cspHash(boot)}); doc != want {
		t.Fatalf("document CSP = %q\nwant %q", doc, want)
	}
	for _, p := range []string{"/csp-test/_next/static/chunks/a.js", "/csp-test/_next/static/chunks/data.json", "/api/x"} {
		if got := get(p); got != consoleCSP {
			t.Errorf("GET %s: CSP = %q, want the strict %q", p, got, consoleCSP)
		}
	}
}
