package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/AxiomOperator/ARTEX/sandbox"
)

type errRunner struct{ err error }

func (r errRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, r.err
}

// TestExecInSandboxPausesOnlyWhenSandboxCannotWork: a failed command in a
// working sandbox is a tool error and must not pause the task; a runner,
// Docker or provisioning outage must.
func TestExecInSandboxPausesOnlyWhenSandboxCannotWork(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		pause bool
	}{
		{"exec failed", fmt.Errorf("%w: start exec: HTTP 500", sandbox.ErrExecFailed), false},
		{"bad request", fmt.Errorf("%w: argv", sandbox.ErrBadRequest), false},
		{"provision failed", fmt.Errorf("%w: no such image", sandbox.ErrProvisionFailed), true},
		{"docker unreachable", fmt.Errorf("%w: dial", sandbox.ErrDockerUnavailable), true},
		{"runner unreachable", fmt.Errorf("%w: connection refused", sandbox.ErrRunnerUnavailable), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var paused []string
			SetSandboxExecutor(&SandboxExecutor{
				Mode:          sandbox.ModeRequired,
				Runner:        errRunner{tc.err},
				OnUnavailable: func(taskID string, _ error) { paused = append(paused, taskID) },
			})
			t.Cleanup(func() { SetSandboxExecutor(nil) })
			ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7"})
			_, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
			if !errors.Is(err, tc.err) {
				t.Fatalf("error = %v, want %v passed through", err, tc.err)
			}
			if got := len(paused) == 1; got != tc.pause {
				t.Fatalf("paused = %v, want pause %v", paused, tc.pause)
			}
		})
	}
}
