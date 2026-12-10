package agents

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/ikaevus/routegate/backend/internal/httpx"
	"github.com/jackc/pgx/v5"
)

var ErrRemovalExchangeRejected = errors.New("credential removal exchange rejected")

// RemovalTransport uses a dedicated exchange connection. The regular
// Agent task repository does not have access to held-removal claims or results.
type RemovalTransport interface {
	ClaimHeldRemoval(context.Context, string) (*AgentDeliveryTask, error)
	AcceptHeldRemovalResult(context.Context, string, string, []byte) error
	ReadHeldRemovalRecoveryApproval(context.Context, string, string) (*AgentRemovalRecoveryApproval, error)
	AcceptHeldRemovalRecoveryObservation(context.Context, string, string, []byte) error
}

// MountHeldRemoval explicitly enables the exchange on an isolated Manager.
// Call during setup, before the mux can serve requests.
func (h *Handler) MountHeldRemoval(mux *http.ServeMux, transport RemovalTransport) {
	h.removal = transport
	mux.HandleFunc("POST /api/v1/agent/credential-removals/claim", requireHeldExchangeHTTPS(h.NextHeldRemoval))
	mux.HandleFunc("POST /api/v1/agent/credential-removals/{job_id}/result", requireHeldExchangeHTTPS(h.CompleteHeldRemoval))
	mux.HandleFunc("POST /api/v1/agent/credential-removals/{job_id}/recovery-approval", requireHeldExchangeHTTPS(h.ReadHeldRemovalRecoveryApproval))
	mux.HandleFunc("POST /api/v1/agent/credential-removals/{job_id}/recovery-observation", requireHeldExchangeHTTPS(h.CompleteHeldRemovalRecoveryObservation))
}

func requireHeldExchangeHTTPS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !heldExchangeHTTPS(r) {
			w.Header().Set("Cache-Control", "no-store")
			httpx.WriteJSON(w, http.StatusForbidden, httpx.Error("https_required", "Credential removal requires HTTPS."))
			return
		}
		next(w, r)
	}
}

func heldExchangeHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// The opt-in Manager listens on loopback, behind the installed proxy
	// which replaces this header with the scheme of the original request.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	values := r.Header.Values("X-Forwarded-Proto")
	return err == nil && net.ParseIP(host).IsLoopback() && len(values) == 1 && values[0] == "https"
}

func (h *Handler) NextHeldRemoval(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := agentBearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeAgentUnauthorized(w)
		return
	}
	if h.removal == nil {
		httpx.WriteJSON(w, http.StatusNotImplemented, httpx.Error("unsupported", "Credential removal delivery is unavailable."))
		return
	}
	task, err := h.removal.ClaimHeldRemoval(r.Context(), HashToken(token))
	if !writeRemovalExchangeError(w, err) {
		httpx.WriteJSON(w, http.StatusOK, HeldRemovalTaskResponse{Task: task})
	}
}

func (h *Handler) CompleteHeldRemoval(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := agentBearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeAgentUnauthorized(w)
		return
	}
	if h.removal == nil {
		httpx.WriteJSON(w, http.StatusNotImplemented, httpx.Error("unsupported", "Credential removal results are unavailable."))
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		httpx.WriteJSON(w, http.StatusBadRequest, httpx.Error("invalid_request", "A bounded removal result is required."))
		return
	}
	if !writeRemovalExchangeError(w, h.removal.AcceptHeldRemovalResult(r.Context(), HashToken(token), r.PathValue("job_id"), data)) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// AgentRemovalRecoveryApproval permits a signed observation of a held failure.
type AgentRemovalRecoveryApproval struct {
	Decision  json.RawMessage `json:"decision"`
	Signature []byte          `json:"signature"`
}

func (h *Handler) ReadHeldRemovalRecoveryApproval(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := agentBearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeAgentUnauthorized(w)
		return
	}
	if h.removal == nil {
		httpx.WriteJSON(w, http.StatusNotImplemented, httpx.Error("unsupported", "Credential removal recovery is unavailable."))
		return
	}
	approval, err := h.removal.ReadHeldRemovalRecoveryApproval(r.Context(), HashToken(token), r.PathValue("job_id"))
	if writeRemovalExchangeError(w, err) {
		return
	}
	if approval == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, approval)
}

func (h *Handler) CompleteHeldRemovalRecoveryObservation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := agentBearerToken(r.Header.Get("Authorization"))
	if !ok {
		writeAgentUnauthorized(w)
		return
	}
	if h.removal == nil {
		httpx.WriteJSON(w, http.StatusNotImplemented, httpx.Error("unsupported", "Credential removal recovery is unavailable."))
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		httpx.WriteJSON(w, http.StatusBadRequest, httpx.Error("invalid_request", "A bounded recovery observation is required."))
		return
	}
	if !writeRemovalExchangeError(w, h.removal.AcceptHeldRemovalRecoveryObservation(r.Context(), HashToken(token), r.PathValue("job_id"), data)) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func writeRemovalExchangeError(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, pgx.ErrNoRows):
		writeAgentUnauthorized(w)
	case errors.Is(err, ErrRemovalExchangeRejected):
		httpx.WriteJSON(w, http.StatusConflict, httpx.Error("removal_rejected", "The credential removal exchange was refused."))
	default:
		httpx.WriteJSON(w, http.StatusInternalServerError, httpx.Error("removal_unavailable", "The credential removal exchange is unavailable."))
	}
	return true
}

// Secret-bearing material is confined to this authenticated Agent response.
// Ordinary task and operator DTOs remain unchanged.
type AgentDeliveryTask struct {
	AgentConfigTask
	CredentialRemoval *AgentCredentialRemovalRequest `json:"credentialRemoval,omitempty"`
	DeliveryExpiresAt *time.Time                     `json:"deliveryExpiresAt,omitempty"`
}
type HeldRemovalTaskResponse struct {
	Task *AgentDeliveryTask `json:"task,omitempty"`
}

// AgentCredentialRemovalRequest is secret-bearing Agent-only task material.
// Keep the independent Manager revocations and Agent tasks schemas in sync;
// never include this payload in operator replies, audit events or logs.
type AgentCredentialRemovalRequest struct {
	SchemaVersion                    int    `json:"schemaVersion"`
	OperationID                      string `json:"operationId"`
	AccountID                        string `json:"accountId"`
	BaselineVersionID                string `json:"baselineVersionId"`
	BaselineRuntimeHash              string `json:"baselineRuntimeHash"`
	CandidateRuntimeHash             string `json:"candidateRuntimeHash"`
	VLESSUUID                        string `json:"vlessUuid"`
	SharedProcessRestartAcknowledged bool   `json:"sharedProcessRestartAcknowledged"`
}
