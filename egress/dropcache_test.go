package egress

import "testing"

// A revoked approval must not keep serving a response cached under it: after
// DropCache the next GET is sent again and so passes the dial-time gates.
func TestDropCacheForcesResend(t *testing.T) {
	g := New(open)
	s := newServer(t, 0, nil)
	do(t, g, task("t1"), "GET", s.URL)
	do(t, g, task("t1"), "GET", s.URL) // cached
	if s.hits.Load() != 1 {
		t.Fatalf("hits %d, want 1 before DropCache", s.hits.Load())
	}
	g.DropCache()
	do(t, g, task("t1"), "GET", s.URL)
	if s.hits.Load() != 2 {
		t.Fatalf("hits %d, want 2: DropCache must force a fresh send", s.hits.Load())
	}
}
