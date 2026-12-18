package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/routegate/routegate/agent/internal/tasks"
)

// ObserveHeldRemovalRecovery fetches consent for a known failed job and lets
// the locally configured observer validate it. The caller owns the lease and
// must close it after reporting the observation.
func (c *Client) ObserveHeldRemovalRecovery(ctx context.Context, token, jobID string, observer tasks.RemovalRecoveryObserver) (*tasks.RemovalRecoveryObservationLease, error) {
	if token == "" || jobID == "" {
		return nil, errors.New("credential removal recovery identity missing")
	}
	path := heldRemovalPath + url.PathEscape(jobID) + "/recovery-approval"
	var envelope struct {
		Decision  json.RawMessage `json:"decision"`
		Signature []byte          `json:"signature"`
	}
	if err := c.doJSONExpectLimit(ctx, http.MethodPost, path, token, nil, &envelope, http.StatusOK, 16*1024); err != nil {
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && statusErr.statusCode == http.StatusNoContent {
			return nil, nil
		}
		return nil, errors.New("credential removal recovery approval unavailable")
	}
	var decision tasks.RemovalRecoveryDecision
	if json.Unmarshal(envelope.Decision, &decision) != nil || decision.JobID != jobID {
		return nil, errors.New("credential removal recovery approval job mismatch")
	}
	lease, err := observer.Begin(ctx, envelope.Decision, envelope.Signature)
	if err != nil {
		return nil, errors.New("credential removal recovery observation refused")
	}
	return lease, nil
}

// ReportHeldRemovalRecovery submits observation evidence while the caller
// retains the local observation lease.
func (c *Client) ReportHeldRemovalRecovery(ctx context.Context, token, jobID string, observation tasks.RemovalRecoveryObservation) error {
	if token == "" || jobID == "" {
		return errors.New("credential removal recovery identity missing")
	}
	path := heldRemovalPath + url.PathEscape(jobID) + "/recovery-observation"
	if c.doJSONExpect(ctx, http.MethodPost, path, token, observation, nil, http.StatusNoContent) != nil {
		return errors.New("credential removal recovery observation was not acknowledged")
	}
	return nil
}
