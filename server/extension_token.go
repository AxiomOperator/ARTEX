package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// The browser extension used to be configured with the operator's full
// session token: whoever read it from chrome.storage could use the whole API
// for seven days. An extension token is a separate HS256 JWT that only
// perm.Extension routes accept (requirePerm). Its audience is not jwtAudience,
// so parseSessionJWT, and with it every session check, refuses it.
//
// It is revoked by a password change (the pwd claim, as for sessions) and by
// DELETE /api/traffic/extension-token, which replaces the generation stored in
// auth.extension_token_gen: every token carries the generation it was minted
// under and is refused once that changes.
const (
	extensionAudience = "artex-extension"
	extensionTokenTTL = 90 * 24 * time.Hour
	authExtGenKey     = "auth.extension_token_gen"
)

type extensionClaims struct {
	Pwd int64  `json:"pwd"`
	Gen string `json:"eg"`
	jwt.RegisteredClaims
}

func (s *Server) extensionGenKey() string {
	if s.extGenKey != "" {
		return s.extGenKey
	}
	return authExtGenKey
}

func newExtensionGen() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// extensionGeneration returns the current generation, read from the settings
// table once and then cached. With create it stores a fresh one when none
// exists yet. An error means no extension token can be accepted.
func (s *Server) extensionGeneration(create bool) (string, error) {
	s.extGenMu.Lock()
	defer s.extGenMu.Unlock()
	if !s.extGenLoaded {
		if s.m == nil || s.m.pg == nil {
			return "", errors.New("settings store unavailable")
		}
		v, _, err := s.m.pg.GetSetting(s.extensionGenKey())
		if err != nil {
			return "", err
		}
		s.extGen, s.extGenLoaded = v, true
	}
	if s.extGen == "" && create {
		gen, err := newExtensionGen()
		if err != nil {
			return "", err
		}
		if err := s.m.pg.SetSetting(s.extensionGenKey(), gen); err != nil {
			return "", err
		}
		s.extGen = gen
	}
	return s.extGen, nil
}

// rotateExtensionGeneration stores a new generation, revoking every
// extension token minted before it.
func (s *Server) rotateExtensionGeneration() error {
	gen, err := newExtensionGen()
	if err != nil {
		return err
	}
	s.extGenMu.Lock()
	defer s.extGenMu.Unlock()
	if s.m == nil || s.m.pg == nil {
		return errors.New("settings store unavailable")
	}
	if err := s.m.pg.SetSetting(s.extensionGenKey(), gen); err != nil {
		return err
	}
	s.extGen, s.extGenLoaded = gen, true
	return nil
}

func signExtensionJWT(key []byte, pwdVersion int64, gen string, now time.Time) (string, time.Time, error) {
	exp := now.Add(extensionTokenTTL)
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, extensionClaims{
		Pwd: pwdVersion,
		Gen: gen,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Audience:  jwt.ClaimStrings{extensionAudience},
			Subject:   "ARTEX",
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(key)
	return tok, exp, err
}

// parseExtensionJWT returns the claims of a valid, non-expired extension
// token. Unlike session tokens, the issuer and audience are required.
func parseExtensionJWT(tokenStr string, key []byte) (*extensionClaims, bool) {
	claims := &extensionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(*jwt.Token) (any, error) {
		return key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())
	if err != nil || !t.Valid {
		return nil, false
	}
	if claims.Issuer != jwtIssuer || !slices.Contains(claims.Audience, extensionAudience) || claims.Gen == "" {
		return nil, false
	}
	return claims, true
}

// extensionTokenOK reports whether token is a live extension token: signed by
// this server, minted under the current password version and generation.
func (s *Server) extensionTokenOK(token string) bool {
	if token == "" || s.pwdState.Load() == pwdUnreadable {
		return false
	}
	claims, ok := parseExtensionJWT(token, s.jwtKey)
	if !ok {
		return false
	}
	if v := s.pwdVersion.Load(); v > 0 && claims.Pwd != v {
		return false
	}
	gen, err := s.extensionGeneration(false)
	if err != nil || gen == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(gen), []byte(claims.Gen)) == 1
}

// POST /api/traffic/extension-token mints a token for the browser extension.
// The route is perm.Authenticated, so it needs a real session: an extension
// token cannot mint another one.
func (s *Server) mintExtensionToken(w http.ResponseWriter, r *http.Request) {
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	gen, err := s.extensionGeneration(true)
	if err != nil {
		log.Printf("[auth] extension token generation: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	tok, exp, err := signExtensionJWT(s.jwtKey, s.pwdVersion.Load(), gen, time.Now())
	if err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"token": tok, "expires_at": exp.UTC().Format(time.RFC3339)})
}

// DELETE /api/traffic/extension-token revokes every extension token.
func (s *Server) revokeExtensionTokens(w http.ResponseWriter, r *http.Request) {
	if err := s.rotateExtensionGeneration(); err != nil {
		log.Printf("[auth] revoke extension tokens: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"revoked": true})
}
