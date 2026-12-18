package revocations

import (
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/routegate/routegate/backend/internal/auth"
	"github.com/routegate/routegate/backend/internal/httpx"
)

func MountOperatorRoutes(mux *http.ServeMux, authenticate func(http.Handler) http.Handler, service *Service) {
	preparation := NewAuthorizedPreparation(service)
	register := func(pattern string, next http.HandlerFunc) {
		protected := authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := authenticatedRevocationActor(r.Context()); err != nil {
				httpx.WriteJSON(w, http.StatusForbidden, httpx.Error("forbidden", "A human super-admin session with revocation permissions is required."))
				return
			}
			next(w, r)
		}))
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if !httpx.RequestUsesHTTPS(r) {
				httpx.WriteJSON(w, http.StatusForbidden, httpx.Error("https_required", "Credential revocation requires HTTPS."))
				return
			}
			protected.ServeHTTP(w, r)
		})
	}

	register("GET /api/v1/credential-revocations/accounts/{account_id}/status", func(w http.ResponseWriter, r *http.Request) {
		status, err := service.readOperatorStatus(r.Context(), r.PathValue("account_id"))
		writeOperatorResult(w, status, err)
	})
	register("POST /api/v1/credential-revocations", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			AccountID                        string `json:"accountId"`
			ServerID                         string `json:"serverId"`
			BaselineVersionID                string `json:"baselineVersionId"`
			BaselineHash                     string `json:"baselineHash"`
			SharedProcessRestartAcknowledged bool   `json:"sharedProcessRestartAcknowledged"`
		}
		if !readOperatorRequest(w, r, &request) {
			return
		}
		p, err := preparation.Prepare(r.Context(), PrepareInput{
			AccountID: request.AccountID, ServerID: request.ServerID,
			BaselineVersionID: request.BaselineVersionID, BaselineHash: request.BaselineHash,
		}, request.SharedProcessRestartAcknowledged)
		writeOperatorResult(w, p, err)
	})
	register("GET /api/v1/credential-revocations/{operation_id}/preview", func(w http.ResponseWriter, r *http.Request) {
		preview, err := service.InspectPreparedRemovalIntegrity(r.Context(), r.PathValue("operation_id"))
		writeOperatorResult(w, preview, err)
	})
	register("POST /api/v1/credential-revocations/{operation_id}/stage", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			CandidateHash               string `json:"candidateHash"`
			ConfirmSharedProcessRestart bool   `json:"confirmSharedProcessRestart"`
		}
		if !readOperatorRequest(w, r, &request) {
			return
		}
		decision, err := service.stageOperatorDecision(r.Context(), r.PathValue("operation_id"), request.CandidateHash, request.ConfirmSharedProcessRestart)
		writeOperatorResult(w, decision, err)
	})
	register("POST /api/v1/credential-revocations/{operation_id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		p, err := preparation.Cancel(r.Context(), r.PathValue("operation_id"))
		writeOperatorResult(w, p, err)
	})
}

func (s *Service) stageOperatorDecision(ctx context.Context, operation, candidateHash string, restartConfirmed bool) (RemovalDispatchDecision, error) {
	var zero RemovalDispatchDecision
	if !restartConfirmed || !validRemovalHash(candidateHash) {
		return zero, ErrPreflight
	}
	u, ok := auth.UserFromContext(ctx)
	if _, err := authenticatedRevocationActor(ctx); !ok || err != nil {
		return zero, ErrPreflight
	}
	pinned, err := s.InspectPreparedRemovalIntegrity(ctx, operation)
	if err != nil || pinned.CandidateHash != candidateHash {
		return zero, ErrPreflight
	}
	if _, err := s.ReservePreparedRemovalJobIDs(ctx, operation); err != nil {
		return zero, err
	}
	approval, err := s.IssuePreparedRemovalDispatchApproval(ctx, PreparedRemovalDispatchApprovalInput{
		OperationID: operation, ConfirmSharedProcessRestart: true,
	})
	if err != nil {
		return zero, err
	}
	stage, err := s.StagePreparedCredentialRemoval(ctx, operation, approval.Nonce, true)
	if err != nil {
		return zero, err
	}
	gate := preparedRemovalDispatchGate{
		OperationID: operation, ServerID: pinned.ServerID, AgentID: stage.AgentID,
		Generation: stage.AgentGeneration, VersionID: stage.CandidateVersionID, JobID: stage.ApplyJobID,
		CandidateHash: stage.CandidateHash, RuntimeHash: stage.CandidateRuntimeHash,
		IssuedAt: approval.IssuedAt, ExpiresAt: approval.ExpiresAt,
	}
	// The independent signer supplies deployment audience and verifier key hash.
	return removalDispatchDecision(pinned, gate, u.ID, u.SessionID, approval.Nonce), nil
}

func readOperatorRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(value) == nil && decoder.Decode(new(json.RawMessage)) == io.EOF {
		return true
	}
	httpx.WriteJSON(w, http.StatusBadRequest, httpx.Error("invalid_request", "A single bounded credential revocation request is required."))
	return false
}

func writeOperatorResult(w http.ResponseWriter, result any, err error) {
	if err != nil {
		httpx.WriteJSON(w, http.StatusConflict, httpx.Error("revocation_blocked", "Credential revocation preflight or the requested transition was refused."))
		return
	}
	httpx.WriteJSON(w, http.StatusOK, result)
}
