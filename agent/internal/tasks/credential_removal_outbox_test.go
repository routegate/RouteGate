package tasks

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCredentialRemovalOutboxRecoversInterruptedMutationWithoutExecution(t *testing.T) {
	executor, task, adapter, _ := removalExecutorFixture(t)
	deadline := time.Now().Add(time.Minute)
	task.DeliveryExpiresAt = &deadline
	adapter.restartHook = func() error { panic("simulated worker exit") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("crash injection did not execute")
			}
		}()
		_, _ = executor.ExecuteHeld(context.Background(), task)
	}()
	fencePath := filepath.Join(executor.receiptDir, "inflight.json")
	fence, err := os.ReadFile(fencePath)
	if err != nil {
		t.Fatal(err)
	}
	active, err := os.ReadFile(executor.activePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewCredentialRemovalExecutor(executor.activePath, executor.receiptDir, executor.serverID, executor.agentID, adapter, true)
	lock, err := restarted.lock()
	if err != nil {
		t.Fatal(err)
	}
	_, pendingErr := restarted.PendingHeldRemovalFailure(context.Background())
	_ = lock.Close()
	if pendingErr == nil {
		t.Fatal("outbox raced a worker holding the runtime lock")
	}
	report, err := restarted.PendingHeldRemovalFailure(context.Background())
	if err != nil || report == nil || report.Code != "interrupted_or_failed_mutation" || report.State != "recovery_required" {
		t.Fatal("interrupted receipt did not become a durable recovery report", report, err)
	}
	replayed, err := restarted.PendingHeldRemovalFailure(context.Background())
	if err != nil || replayed == nil || *replayed != *report {
		t.Fatal("interruption report changed on replay", replayed, err)
	}
	afterFence, _ := os.ReadFile(fencePath)
	afterActive, _ := os.ReadFile(executor.activePath)
	if !bytes.Equal(fence, afterFence) || !bytes.Equal(active, afterActive) || adapter.restarts != 1 {
		t.Fatal("outbox changed runtime or cleared its fence")
	}
	changed := *report
	changed.Before.PID++
	if err := restarted.AcknowledgeHeldRemovalFailure(context.Background(), changed); err == nil {
		t.Fatal("changed report was acknowledged")
	}
	if err := restarted.AcknowledgeHeldRemovalFailure(context.Background(), *report); err != nil {
		t.Fatal(err)
	}
	if acknowledged, err := restarted.AcknowledgedHeldRemovalFailure(context.Background()); err != nil || acknowledged == nil || *acknowledged != *report {
		t.Fatal("acknowledged failure not available to recovery", acknowledged, err)
	}
	if pending, err := restarted.PendingHeldRemovalFailure(context.Background()); err != nil || pending != nil {
		t.Fatal("acknowledged report remained pending", pending, err)
	}
	if _, err := os.Stat(fencePath); err != nil {
		t.Fatal("acknowledgement removed mutation fence", err)
	}
}
