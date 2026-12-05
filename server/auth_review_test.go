package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestLimiterKeyGroupsIPv6By64(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1":               "192.0.2.1",
		"::ffff:192.0.2.1":        "192.0.2.1",
		"2001:db8:1:2::1":         "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::abcd": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":         "2001:db8:1:3::/64",
		"fe80::1%eth0":            "fe80::/64",
		"not-an-ip":               "not-an-ip",
	}
	for in, want := range cases {
		if got := limiterKey(in); got != want {
			t.Errorf("limiterKey(%q)=%q want %q", in, got, want)
		}
	}
}

func TestLoginRateLimitGroupsIPv6Slash64(t *testing.T) {
	clk := newFakeClock()
	_, post := loginServer(t, clk)
	for i := range loginMaxAttempts {
		remote := fmt.Sprintf("[2001:db8:1:2::%x]:40000", i+1)
		if w := post(remote, "wrong-password", nil); w.Code != 401 {
			t.Fatalf("attempt %d: status=%d want 401", i+1, w.Code)
		}
	}
	if w := post("[2001:db8:1:2::beef]:40000", "wrong-password", nil); w.Code != 429 {
		t.Fatalf("new address in the same /64: status=%d want 429", w.Code)
	}
	if w := post("[2001:db8:1:3::1]:40000", oldPassword, nil); w.Code != 200 {
		t.Fatalf("other /64: status=%d want 200", w.Code)
	}
}

func TestLoginRejectsOversizeBody(t *testing.T) {
	clk := newFakeClock()
	s, _ := loginServer(t, clk)
	hash, _ := bcrypt.GenerateFromPassword([]byte(oldPassword), bcrypt.MinCost)
	called := false
	getSetting := func(string) (string, bool, error) { called = true; return string(hash), true, nil }
	pad := strings.Repeat("a", authBodyMaxBytes)
	body := fmt.Sprintf(`{"username":"ARTEX","password":%q,"pad":%q}`, oldPassword, pad)
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:1"
	w := httptest.NewRecorder()
	s.login(w, r, getSetting)
	if w.Code != 400 && w.Code != 413 {
		t.Fatalf("status=%d want 400/413; body=%s", w.Code, w.Body.String())
	}
	if called {
		t.Fatal("an oversize body reached the password check")
	}
}

// A password change that publishes a new version while a login with the old
// password is still running must not hand that login a token for the new version.
func TestLoginSignsVersionOfVerifiedHash(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte(oldPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	clk := newFakeClock()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), loginLimit: newLoginLimiter(clk.now), pwdLimit: newLoginLimiter(clk.now)}
	s.applyPasswordVersion(1)
	getSetting := func(key string) (string, bool, error) {
		// The old hash is read, then the rotation commits and publishes version 2
		// before the login signs its token.
		defer s.applyPasswordVersion(2)
		return string(hash), true, nil
	}
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(fmt.Sprintf(`{"username":"ARTEX","password":%q}`, oldPassword)))
	r.RemoteAddr = "192.0.2.60:1"
	w := httptest.NewRecorder()
	s.login(w, r, getSetting)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("no token: %s", w.Body.String())
	}
	if verifyJWT(resp.Token, s.jwtKey, 2) {
		t.Fatal("a login verified against the old hash got a token valid after the rotation")
	}
	if !verifyJWT(resp.Token, s.jwtKey, 1) {
		t.Fatal("token should carry the version of the hash it was verified against")
	}
}
