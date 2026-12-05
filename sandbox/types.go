package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pinned environment variables, defaults, limits, and labels from CONTRACT.md.
const (
	ModeRequired = "required"
	ModeOff      = "off"

	EnvSandboxMode   = "ARTEX_SANDBOX"
	EnvRunnerURL     = "ARTEX_RUNNER_URL"
	EnvRunnerToken   = "ARTEX_RUNNER_TOKEN"
	EnvWorkerImage   = "ARTEX_WORKER_IMAGE"
	EnvProxyImage    = "ARTEX_EGRESS_PROXY_IMAGE"
	EnvWorkspaceRoot = "ARTEX_WORKSPACE_ROOT"
	EnvAuditRoot     = "ARTEX_AUDIT_ROOT"
	EnvTaskNetPrefix = "ARTEX_TASK_NET_PREFIX"
	EnvEgressNet     = "ARTEX_EGRESS_NET"
	EnvRunnerBackend = "ARTEX_RUNNER_BACKEND"

	BackendDocker     = "docker"
	BackendKubernetes = "kubernetes"

	DefaultRunnerURL     = "http://artex-runner:8789"
	DefaultRunnerAddr    = ":8789"
	DefaultWorkerImage   = "artex-worker:local"
	DefaultProxyImage    = "artex-egress-proxy:local"
	DefaultWorkspaceRoot = "/app/data/tasks"
	DefaultAuditRoot     = "/app/data/egress-audit"
	DefaultTaskNetPrefix = "artex-task-"
	DefaultEgressNet     = "egress-net"

	DefaultProxyPort = 3128
	DefaultSocksPort = 1080

	DefaultTimeoutMS = 600000
	MaxTimeoutMS     = 3600000
	MaxOutputBytes   = 1 << 20 // 1 MiB per stream
	MaxEnvValueBytes = 8192

	LabelTask      = "artex.task"
	LabelComponent = "artex.component"
	LabelManagedBy = "artex.managed_by"

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "artex-runner"

	WorkerUID = 10001
	WorkerGID = 10001
)

// Typed client / runner errors.
var (
	ErrRunnerUnavailable = errors.New("sandbox runner unavailable")
	ErrUnauthorized      = errors.New("sandbox runner unauthorized")
	ErrBadRequest        = errors.New("sandbox runner invalid request")
	ErrNotFound          = errors.New("sandbox task not found")
	ErrDockerUnavailable = errors.New("sandbox runner cannot reach docker")
	// ErrProvisionFailed means the runner is up but cannot set up this task's
	// sandbox (network, egress proxy or worker cannot be created or started,
	// image missing, pod never ready). No command of the task can run until an
	// operator fixes it, so it counts as unavailable and pauses the task
	// (runner HTTP 503).
	ErrProvisionFailed = errors.New("sandbox runner cannot provision the task sandbox")
	// ErrExecFailed means one command could not be run, or its completion could
	// not be proven, in a sandbox that was provisioned (exec create/start
	// refused, the output stream broke, the exec overran its own deadline). The
	// agent gets a tool error and the task keeps running: it is deliberately not
	// unavailable, so one bad command does not pause the whole task (runner HTTP
	// 422). The runner removes a worker it cannot trust, and the next command
	// provisions a fresh one; if that fails, ErrProvisionFailed pauses.
	ErrExecFailed = errors.New("sandbox command execution failed")
	// ErrMissingSandboxContext marks a call that never reached the runner: the
	// context carries no task sandbox run info (e.g. a standalone chat agent,
	// #805). It is deliberately not runner-unavailable: the runner may be
	// healthy, and IsUnavailable must not send operators debugging it.
	ErrMissingSandboxContext = errors.New("missing sandbox execution context")
)

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv         []string          `json:"argv"`
	Workdir      string            `json:"workdir,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ScopeDomains []string          `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string          `json:"scope_cidrs,omitempty"`

	// droppedScope holds the scope entries ValidateExecRequest dropped as
	// invalid, for the runner's log.
	droppedScope []string
}

// ExecResponse is the response body for POST /v1/tasks/{id}/exec.
type ExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	OK      bool   `json:"ok"`
	Docker  bool   `json:"docker"`
	Workers int    `json:"workers"`
	Version string `json:"version"`
	// MissingImages lists the worker and egress-proxy images the backend cannot
	// find. A task cannot start while it is non-empty: the runner would fail to
	// create the task's containers on the first command.
	MissingImages []string `json:"missing_images,omitempty"`
}

// BuildImagesHint is the command that builds the sandbox images a Compose
// install needs besides the panel and the runner (they sit in the build-only
// profile, which `docker compose up --build` skips).
const BuildImagesHint = "docker compose --profile build-only build artex-worker artex-egress-proxy"

// PanelConfig holds panel-side sandbox configuration parsed from env.
type PanelConfig struct {
	Mode        string
	RunnerURL   string
	RunnerToken string
}

// ModeFromEnv reads ARTEX_SANDBOX. Unset/empty defaults to "required".
func ModeFromEnv() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvSandboxMode)))
	switch raw {
	case "", ModeRequired:
		return ModeRequired, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q or %q)", EnvSandboxMode, raw, ModeRequired, ModeOff)
	}
}

// PanelConfigFromEnv parses panel sandbox env vars (ARTEX_SANDBOX, ARTEX_RUNNER_URL, ARTEX_RUNNER_TOKEN).
func PanelConfigFromEnv() (PanelConfig, error) {
	mode, err := ModeFromEnv()
	if err != nil {
		return PanelConfig{}, err
	}
	u := strings.TrimSpace(os.Getenv(EnvRunnerURL))
	if u == "" {
		u = DefaultRunnerURL
	}
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: strings.TrimSpace(os.Getenv(EnvRunnerToken)),
	}, nil
}

// keepsOwnClass reports whether err already carries a class the runner maps to
// its own status, or is a cancellation (the caller went away: no status is read).
func keepsOwnClass(err error) bool {
	return errors.Is(err, ErrBadRequest) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDockerUnavailable) ||
		errors.Is(err, ErrProvisionFailed) || errors.Is(err, ErrExecFailed) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// ProvisionErr marks a backend failure to set up a task's sandbox as
// ErrProvisionFailed, unless it already has a class of its own.
func ProvisionErr(err error) error {
	if err == nil || keepsOwnClass(err) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrProvisionFailed, err)
}

// ExecErr marks a backend failure of one command as ErrExecFailed, unless it
// already has a class of its own (Docker unreachable stays unavailable).
func ExecErr(err error) error {
	if err == nil || keepsOwnClass(err) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrExecFailed, err)
}

// IsUnavailable reports whether err means the task's sandbox cannot work: the
// runner or Docker cannot be reached, or the runner cannot provision the task's
// sandbox. ErrExecFailed (one command failed in a working sandbox) is not.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable) || errors.Is(err, ErrProvisionFailed)
}
