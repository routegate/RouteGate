package tasks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ikaevus/routegate/agent/internal/config"
	"github.com/ikaevus/routegate/agent/internal/heartbeat"
	"github.com/ikaevus/routegate/agent/internal/tasks"
)

// Started only by the existing disposable PostgreSQL/systemd CI fixture.
func TestCredentialRemovalRealManagerChild(t *testing.T) {
	if os.Getenv("ROUTEGATE_TEST_REMOVAL_MANAGER_CHILD") != "1" {
		t.Skip("requires the isolated Manager parent")
	}
	if os.Geteuid() != 0 || os.Getenv("ROUTEGATE_TEST_REMOVAL_SYSTEMD") != "1" {
		t.Fatal("requires disposable root systemd runner")
	}
	var input struct {
		ManagerURL, Token  string
		ResultAckFault     string
		RecoveryAudience   string
		RecoveryPublicKey  string
		RecoveryGeneration int64
		Fixture            tasks.ManagerPreparedRealityFixture
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		t.Fatal("invalid private Manager input")
	}
	// Heartbeat discovers installed capabilities through PATH, independently of
	// the executor's configured binary. Expose the same checksum-verified CI
	// runtime to discovery; never forge capabilities in the Manager database.
	binary, err := filepath.Abs(os.Getenv("ROUTEGATE_TEST_SING_BOX"))
	if err != nil || filepath.Base(binary) != "sing-box" {
		t.Fatal("invalid disposable sing-box path")
	}
	t.Setenv("PATH", filepath.Dir(binary)+string(os.PathListSeparator)+os.Getenv("PATH"))
	detected, err := exec.LookPath("sing-box")
	if err != nil || detected != binary {
		t.Fatal("heartbeat discovery does not resolve the disposable runtime")
	}
	// The production Runner uses the shared default fence directory. Refuse any
	// pre-existing state; only this disposable child may create and remove it.
	if _, err := os.Lstat(tasks.DefaultRuntimeMutationDir); !os.IsNotExist(err) {
		t.Fatal("disposable Runner requires an absent shared runtime directory")
	}
	// The installer normally provisions this stable parent. The isolated
	// Runner fixture skips installation, so provide it before lock admission.
	parent := filepath.Dir(tasks.DefaultRuntimeMutationDir)
	if err := os.Mkdir(parent, 0700); err == nil {
		defer os.Remove(parent) // Remove only our empty parent, never existing state.
	} else if !os.IsExist(err) {
		t.Fatal("cannot provision disposable Agent state parent")
	}
	defer os.RemoveAll(tasks.DefaultRuntimeMutationDir)
	expectRecovery := input.ResultAckFault == "restart_failure"
	tasks.RunManagerPreparedRealityFixture(t, input.Fixture, binary, tasks.DefaultRuntimeMutationDir, expectRecovery,
		func(ctx context.Context, task tasks.ConfigTask, _ tasks.CredentialRemovalExecutor, active, unit string) (tasks.CredentialRemovalReport, error) {
			var zero tasks.CredentialRemovalReport
			if expectRecovery {
				installRemovalRestartFault(t, unit)
			}
			runner := heartbeat.NewRunner(config.Config{
				ManagerURL: input.ManagerURL, AgentToken: input.Token,
				AgentID: task.AgentID, ServerID: task.ServerID,
				ActiveConfigPath: active, ConfigStagingDir: filepath.Dir(active),
				SingBoxPath: os.Getenv("ROUTEGATE_TEST_SING_BOX"), SingBoxServiceName: unit,
				ServiceControlEnabled: true, ExperimentalRuntimeMutationFencing: true,
				ExperimentalCredentialRemoval: true,
				RemovalRecoveryAudience: input.RecoveryAudience, RemovalRecoveryPublicKey: input.RecoveryPublicKey,
				RemovalRecoveryAgentGeneration: input.RecoveryGeneration,
			}, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
			firstErr := runner.Run(ctx, true)
			path := filepath.Join(tasks.DefaultRuntimeMutationDir, task.CredentialRemoval.OperationID+".json")
			if expectRecovery {
				if firstErr == nil || firstErr.Error() != "credential removal requires reconciliation" {
					return zero, errors.New("Runner did not report the injected restart failure")
				}
				if err := runner.Run(ctx, true); err != nil {
					return zero, isolatedRunnerFailure(err)
				}
				var receipt struct {
					Report            tasks.CredentialRemovalReport
					Acknowledged      bool
					RecoveryAttemptID string
				}
				data, err := os.ReadFile(path)
				if err != nil || json.Unmarshal(data, &receipt) != nil || !receipt.Acknowledged || receipt.RecoveryAttemptID == "" {
					return zero, errors.New("Runner did not checkpoint the recovery observation")
				}
				return receipt.Report, nil
			}
			if input.ResultAckFault == "none" {
				if firstErr != nil {
					return zero, isolatedRunnerFailure(firstErr)
				}
			} else if firstErr == nil || firstErr.Error() != "credential removal result was not acknowledged" {
				return zero, errors.New("Runner did not surface the injected result acknowledgement failure")
			}
			before, err := os.ReadFile(path)
			if err != nil {
				return zero, errors.New("Runner did not persist a removal receipt")
			}
			var receipt struct {
				Report tasks.CredentialRemovalReport
			}
			if json.Unmarshal(before, &receipt) != nil || receipt.Report.State != "succeeded" {
				return zero, errors.New("Runner removal receipt is not successful")
			}
			if err := runner.Run(ctx, true); err != nil {
				return zero, isolatedRunnerFailure(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				return zero, errors.New("completed receipt changed during second Runner cycle")
			}
			if input.ResultAckFault == "before_result_commit" {
				if err := runner.Run(ctx, true); err != nil {
					return zero, isolatedRunnerFailure(err)
				}
				after, err = os.ReadFile(path)
				if err != nil || !bytes.Equal(before, after) {
					return zero, errors.New("completed receipt changed after acknowledged replay")
				}
			}
			return receipt.Report, nil
		})
}

// Fault only the exact restart of this disposable unit. All other commands,
// including the cleanup, continue to use the original systemctl.
func installRemovalRestartFault(t *testing.T, unit string) {
	t.Helper()
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := `#!/bin/sh
if [ "$#" -eq 2 ] && [ "$1" = restart ] && [ "$2" = "$ROUTEGATE_FIXTURE_UNIT" ]; then
  exit 1
fi
exec "$ROUTEGATE_FIXTURE_SYSTEMCTL" "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ROUTEGATE_FIXTURE_SYSTEMCTL", systemctl)
	t.Setenv("ROUTEGATE_FIXTURE_UNIT", unit)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// Report only fixed errors from the held client; arbitrary transport errors
// can include private URLs or response data and must stay suppressed.
func isolatedRunnerFailure(err error) error {
	switch err.Error() {
	case "credential removal claim failed",
		"credential removal requires reconciliation",
		"credential removal result was not acknowledged":
		return errors.New(err.Error())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("Runner context deadline exceeded")
	}
	return errors.New("Runner failed outside held-removal exchange")
}
