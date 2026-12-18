package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/routegate/routegate/agent/internal/tasks"
)

const heldRemovalPath = "/api/v1/agent/credential-removals/"

// ProcessHeldRemoval deliberately uses neither generic task dispatch nor
// generic completion. Unknown outcomes are left for recovery.
func (c *Client) ProcessHeldRemoval(ctx context.Context, token string, executor tasks.CredentialRemovalExecutor) (*tasks.CredentialRemovalReport, error) {
	pending, err := executor.PendingHeldRemovalFailure(ctx)
	if err != nil {
		return nil, errors.New("credential removal result state unavailable")
	}
	if pending != nil {
		return c.deliverHeldRemovalFailure(ctx, token, executor, *pending)
	}
	var work struct {
		nextTaskResponse
		RecoveryChallenge json.RawMessage `json:"recoveryChallenge,omitempty"`
	}
	if c.doJSONExpect(ctx, http.MethodPost, heldRemovalPath+"claim", token, nil, &work, http.StatusOK) != nil || work.RecoveryChallenge != nil {
		return nil, errors.New("credential removal claim failed")
	}
	if work.Task == nil {
		return nil, nil
	}
	report, err := executor.ExecuteHeld(ctx, *work.Task)
	if err != nil {
		if report.State == "recovery_required" {
			pending, readErr := executor.PendingHeldRemovalFailure(ctx)
			if readErr == nil && pending != nil && pending.JobID == work.Task.ID {
				return c.deliverHeldRemovalFailure(ctx, token, executor, *pending)
			}
		}
		return nil, errors.New("credential removal requires reconciliation")
	}
	path := heldRemovalPath + url.PathEscape(report.JobID) + "/result"
	if c.doJSONExpect(ctx, http.MethodPost, path, token, report, nil, http.StatusNoContent) != nil {
		return nil, errors.New("credential removal result was not acknowledged")
	}
	return &report, nil
}

func (c *Client) deliverHeldRemovalFailure(ctx context.Context, token string, executor tasks.CredentialRemovalExecutor, report tasks.CredentialRemovalReport) (*tasks.CredentialRemovalReport, error) {
	path := heldRemovalPath + url.PathEscape(report.JobID) + "/result"
	if c.doJSONExpect(ctx, http.MethodPost, path, token, report, nil, http.StatusNoContent) != nil {
		return nil, errors.New("credential removal result was not acknowledged")
	}
	if executor.AcknowledgeHeldRemovalFailure(ctx, report) != nil {
		return nil, errors.New("credential removal acknowledgement was not saved")
	}
	return &report, errors.New("credential removal requires reconciliation")
}
