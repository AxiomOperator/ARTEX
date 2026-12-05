package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const classifyToken = "classify-runner-token-0123456789abcdef"

// TestClientClassifiesRunnerStatus: the runner's status decides whether the
// panel pauses the task (IsUnavailable) or hands the agent a tool error.
func TestClientClassifiesRunnerStatus(t *testing.T) {
	cases := []struct {
		status      int
		want        error
		unavailable bool
	}{
		{http.StatusBadRequest, ErrBadRequest, false},
		{http.StatusUnauthorized, ErrUnauthorized, false},
		{http.StatusNotFound, ErrNotFound, false},
		{http.StatusConflict, ErrDockerUnavailable, true},
		{http.StatusServiceUnavailable, ErrProvisionFailed, true},
		{http.StatusUnprocessableEntity, ErrExecFailed, false},
		{http.StatusInternalServerError, ErrRunnerUnavailable, true}, // unclassified: fail closed
		{http.StatusBadGateway, ErrRunnerUnavailable, true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(`{"error":"x"}`))
			}))
			defer srv.Close()
			_, err := NewClient(srv.URL, classifyToken).Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
			if !errors.Is(err, tc.want) {
				t.Fatalf("HTTP %d: got %v, want %v", tc.status, err, tc.want)
			}
			if IsUnavailable(err) != tc.unavailable {
				t.Fatalf("HTTP %d: IsUnavailable = %v, want %v (err %v)", tc.status, !tc.unavailable, tc.unavailable, err)
			}
		})
	}
}

// TestClientTransportFailureIsUnavailable: a runner that cannot be reached at
// all stays unavailable.
func TestClientTransportFailureIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	_, err := NewClient(url, classifyToken).Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
	if !errors.Is(err, ErrRunnerUnavailable) || !IsUnavailable(err) {
		t.Fatalf("connection refused must be runner-unavailable, got %v", err)
	}
}

type errBackend struct {
	*fakeBackend
	execErr error
}

func (b errBackend) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, b.execErr
}

// TestRunnerMapsBackendErrorClasses: each backend error class reaches the
// client as the status that keeps its meaning, end to end.
func TestRunnerMapsBackendErrorClasses(t *testing.T) {
	cases := []struct {
		name        string
		err         error
		status      int
		unavailable bool
	}{
		{"docker unreachable", fmt.Errorf("%w: dial unix", ErrDockerUnavailable), http.StatusConflict, true},
		{"provision", ProvisionErr(errors.New("create container artex-worker-1: HTTP 404: no such image")), http.StatusServiceUnavailable, true},
		{"exec", ExecErr(errors.New("start exec: HTTP 500")), http.StatusUnprocessableEntity, false},
		{"exec with docker gone", ExecErr(errors.Join(errors.New("start exec"), fmt.Errorf("%w: eof", ErrDockerUnavailable))), http.StatusConflict, true},
		{"not found", fmt.Errorf("%w: task 1", ErrNotFound), http.StatusNotFound, false},
		{"unclassified", errors.New("boom"), http.StatusInternalServerError, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs, err := NewRunnerServer(classifyToken, "v", errBackend{newFakeBackend(), tc.err})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(rs.Handler())
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tasks/1/exec", strings.NewReader(`{"argv":["true"],"timeout_ms":1000}`))
			req.Header.Set("Authorization", "Bearer "+classifyToken)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			_, cerr := NewClient(srv.URL, classifyToken).Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000})
			if IsUnavailable(cerr) != tc.unavailable {
				t.Fatalf("client IsUnavailable = %v, want %v (err %v)", !tc.unavailable, tc.unavailable, cerr)
			}
		})
	}
}

// TestProvisionAndExecErrKeepOwnClass: the wrappers never relabel an error
// that already has a class (or a cancellation).
func TestProvisionAndExecErrKeepOwnClass(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("%w: x", ErrBadRequest), fmt.Errorf("%w: x", ErrNotFound),
		fmt.Errorf("%w: x", ErrDockerUnavailable), context.Canceled, context.DeadlineExceeded,
	} {
		if got := ProvisionErr(err); got != err {
			t.Errorf("ProvisionErr(%v) = %v, want it unchanged", err, got)
		}
		if got := ExecErr(err); got != err {
			t.Errorf("ExecErr(%v) = %v, want it unchanged", err, got)
		}
	}
	if ProvisionErr(nil) != nil || ExecErr(nil) != nil {
		t.Fatal("nil must stay nil")
	}
	if e := ExecErr(ProvisionErr(errors.New("x"))); !errors.Is(e, ErrProvisionFailed) || errors.Is(e, ErrExecFailed) {
		t.Fatalf("a provision failure must stay one: %v", e)
	}
}
