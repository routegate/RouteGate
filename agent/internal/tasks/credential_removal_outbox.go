package tasks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// PendingHeldRemovalFailure reads durable delivery state under the same
// nonblocking lock as the executor. It never reads credentials or starts a
// service. A saved report can be delivered after task authority has expired.
func (e CredentialRemovalExecutor) PendingHeldRemovalFailure(ctx context.Context) (*CredentialRemovalReport, error) {
	return e.heldRemovalFailure(ctx, false)
}

// AcknowledgedHeldRemovalFailure returns the retained failure for observation.
func (e CredentialRemovalExecutor) AcknowledgedHeldRemovalFailure(ctx context.Context) (*CredentialRemovalReport, error) {
	return e.heldRemovalFailure(ctx, true)
}

func (e CredentialRemovalExecutor) heldRemovalFailure(ctx context.Context, acknowledged bool) (*CredentialRemovalReport, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	fencePath := filepath.Join(e.receiptDir, "inflight.json")
	if _, err := os.Lstat(fencePath); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	lock, err := e.lock()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	fence, err := readRemovalFile(fencePath, 16384, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !validRemovalHash(string(fence)) {
		return nil, ErrCredentialRemoval
	}
	entries, err := os.ReadDir(e.receiptDir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		operation := strings.TrimSuffix(entry.Name(), ".json")
		if !canonicalTaskIDPattern.MatchString(operation) || entry.Name() != operation+".json" {
			continue
		}
		receipt, err := e.readHeldRemovalReceipt(operation)
		if err != nil {
			return nil, err
		}
		if !receipt.Held || receipt.Acknowledged != acknowledged || receipt.Fingerprint != string(fence) || receipt.Report.State == "succeeded" {
			continue
		}
		if receipt.Report.ServerID != e.serverID || receipt.Report.AgentID != e.agentID {
			return nil, ErrCredentialRemoval
		}
		if !acknowledged && receipt.Report.State == "applying" && validRemovalGeneration(receipt.Report.Before) {
			// Acquiring runtime.lock proves the previous admitted worker has
			// exited. Persist the uncertain outcome before attempting delivery.
			receipt.Report.State = "recovery_required"
			receipt.Report.Code = "interrupted_or_failed_mutation"
			if err := e.saveHeldRemovalReceipt(operation, receipt); err != nil {
				return nil, err
			}
		}
		if !validHeldRemovalFailure(receipt.Report) {
			return nil, ErrCredentialRemoval
		}
		return &receipt.Report, nil
	}
	return nil, nil
}

// Acknowledgement changes only local delivery state after Manager has stored
// this exact report. It grants no execution or recovery authority.
func (e CredentialRemovalExecutor) AcknowledgeHeldRemovalFailure(ctx context.Context, report CredentialRemovalReport) error {
	if ctx.Err() != nil || !validHeldRemovalFailure(report) ||
		report.ServerID != e.serverID || report.AgentID != e.agentID {
		return ErrCredentialRemoval
	}
	lock, err := e.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	receipt, err := e.readHeldRemovalReceipt(report.OperationID)
	if err != nil || !receipt.Held || receipt.Report != report {
		return ErrCredentialRemoval
	}
	fence, err := readRemovalFile(filepath.Join(e.receiptDir, "inflight.json"), 16384, true)
	if err != nil || string(fence) != receipt.Fingerprint {
		return ErrCredentialRemoval
	}
	if receipt.Acknowledged {
		return nil
	}
	receipt.Acknowledged = true
	return e.saveHeldRemovalReceipt(report.OperationID, receipt)
}

func (e CredentialRemovalExecutor) readHeldRemovalReceipt(operation string) (removalReceipt, error) {
	var receipt removalReceipt
	if !canonicalTaskIDPattern.MatchString(operation) {
		return receipt, ErrCredentialRemoval
	}
	data, err := readRemovalFile(filepath.Join(e.receiptDir, operation+".json"), 16384, true)
	if err != nil {
		return receipt, err
	}
	if _, _, _, err := canonicalRemovalJSON(data); err != nil {
		return receipt, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || !validRemovalHash(receipt.Fingerprint) ||
		receipt.Report.OperationID != operation {
		return removalReceipt{}, ErrCredentialRemoval
	}
	return receipt, nil
}

func (e CredentialRemovalExecutor) saveHeldRemovalReceipt(operation string, receipt removalReceipt) error {
	data, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeRemovalFile(filepath.Join(e.receiptDir, operation+".json"), data)
}

func validHeldRemovalFailure(report CredentialRemovalReport) bool {
	for _, id := range []string{report.OperationID, report.JobID, report.AccountID, report.ServerID, report.AgentID, report.BaselineVersionID, report.ConfigVersionID} {
		if !canonicalTaskIDPattern.MatchString(id) {
			return false
		}
	}
	if report.SchemaVersion != 1 || !validRemovalHash(report.ConfigHash) || !validRemovalHash(report.BaselineRuntimeHash) {
		return false
	}
	return validSavedRemovalFailure(report)
}

func validSavedRemovalFailure(report CredentialRemovalReport) bool {
	switch report.Code {
	case "interrupted_or_failed_mutation", "promotion_failed", "restart_failed", "restart_not_verified", "runtime_not_enabled",
		"listener_not_verified", "applied_evidence_changed", "receipt_write_failed", "fence_clear_failed":
	default:
		return false
	}
	return report.State == "recovery_required" && validRemovalGeneration(report.Before) &&
		(report.After == (RuntimeGeneration{}) || validRemovalGeneration(report.After)) &&
		(report.ActiveRuntimeHash == "" || validRemovalHash(report.ActiveRuntimeHash)) &&
		(report.ListenerPort == 0 || (report.ListenerPort > 0 && report.ListenerPort <= 65535)) &&
		(report.SessionEffect == "" || report.SessionEffect == "shared_process_restart_observed")
}

