package server

import (
	"context"
	"sync"
	"testing"
)

// A stale run whose claim was taken over by a newer run for the same intent in
// this process must not remove, cancel or complete the newer run's entry.
func TestDetachStaleWorkLeavesTakeoverRunLive(t *testing.T) {
	e := NewEngine(nil)
	oldCtx, oldCancel := context.WithCancelCause(context.Background())
	oldRun := e.registerWork(7, oldCancel)
	newCtx, newCancel := context.WithCancelCause(context.Background())
	newRun := e.registerWork(7, newCancel)
	if err := e.SteerWork(7, "steer for the new run"); err != nil {
		t.Fatal(err)
	}

	_, completeOld := e.detachWork(7, oldRun)
	completeOld(nil)

	if oldCtx.Err() == nil {
		t.Fatal("stale run's own context was not released")
	}
	if newCtx.Err() != nil {
		t.Fatalf("stale detach cancelled the takeover run: %v", context.Cause(newCtx))
	}
	e.workMu.Lock()
	cur := e.work[7]
	e.workMu.Unlock()
	if cur != newRun {
		t.Fatal("stale detach removed the takeover run's control entry")
	}
	select {
	case <-newRun.done:
		t.Fatal("stale completion signalled the takeover run's done channel")
	default:
	}
	if msg, ok := e.drainSteer(7); !ok || msg != "steer for the new run" {
		t.Fatalf("takeover run lost its queued steering: %q %v", msg, ok)
	}
	if err := e.KillWork(7); err != nil {
		t.Fatalf("kill after stale detach: %v", err)
	}
	if newCtx.Err() == nil {
		t.Fatal("kill did not reach the takeover run")
	}
	_, completeNew := e.detachWork(7, newRun)
	completeNew(nil)
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if len(e.work) != 0 {
		t.Fatalf("work entries left: %v", e.work)
	}
}

// SteerWork must never queue a message after the run it checked has detached:
// either it errors, or detachWork clears the message with the run.
func TestSteerWorkDoesNotOutliveDetach(t *testing.T) {
	for i := 0; i < 200; i++ {
		e := NewEngine(nil)
		_, cancel := context.WithCancelCause(context.Background())
		run := e.registerWork(9, cancel)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = e.SteerWork(9, "late") }()
		go func() { defer wg.Done(); _, c := e.detachWork(9, run); c(nil) }()
		wg.Wait()
		if msg, ok := e.drainSteer(9); ok {
			t.Fatalf("iteration %d: steering %q queued for a detached run", i, msg)
		}
	}
}
