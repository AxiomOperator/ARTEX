package db

import "testing"

// A rerun rollback must not overwrite an intent a worker claimed after ReopenIntent.
func TestRestoreReopenedIntentFencedByOpenState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("test", "rerun restore")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// Still open: restored with its blocked reason.
	a, err := es.AddIntent(map[string]any{"summary": "a"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentBlockedReason(a, "llm_unavailable"); err != nil {
		t.Fatal(err)
	}
	if ok, err := es.ReopenIntent(a); err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	if ok, err := es.RestoreReopenedIntent(a, "blocked", "llm_unavailable"); err != nil || !ok {
		t.Fatalf("restore open intent: %v %v", ok, err)
	}
	n, err := es.GetNode(a)
	if err != nil {
		t.Fatal(err)
	}
	if n.State != "blocked" || n.BlockedReason != "llm_unavailable" {
		t.Fatalf("restored state=%q reason=%q", n.State, n.BlockedReason)
	}

	// Claimed in the window: left running, claim still settles.
	b, err := es.AddIntent(map[string]any{"summary": "b"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(b, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if ok, err := es.ReopenIntent(b); err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	token, err := es.ClaimIntentToken(b, "w1")
	if err != nil || token == "" {
		t.Fatalf("claim: %q %v", token, err)
	}
	if ok, err := es.RestoreReopenedIntent(b, "exhausted", ""); err != nil || ok {
		t.Fatalf("restore over a live claim: ok=%v err=%v", ok, err)
	}
	if err := es.SettleIntentClaim(b, token, "done"); err != nil {
		t.Fatalf("worker settle after fenced restore: %v", err)
	}
}
