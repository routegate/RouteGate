package revocations

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/ikaevus/routegate/backend/internal/agents"
	"github.com/jackc/pgx/v5"
)

// ReadHeldRemovalRecoveryApproval returns observation consent to the Agent
// bound to the held job. It creates no claim, job or restart authority.
func (s *Service) ReadHeldRemovalRecoveryApproval(ctx context.Context, tokenHash, jobID string) (*agents.AgentRemovalRecoveryApproval, error) {
	if !evidenceID.MatchString(jobID) {
		return nil, agents.ErrRemovalExchangeRejected
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	approval, err := readLiveHeldRecoveryApproval(ctx, tx, tokenHash, jobID)
	if err != nil || approval == nil {
		return approval, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return approval, nil
}

func readLiveHeldRecoveryApproval(ctx context.Context, tx pgx.Tx, tokenHash, jobID string) (*agents.AgentRemovalRecoveryApproval, error) {
	agentID, err := lockHeldRemovalAgent(ctx, tx, tokenHash)
	if err != nil {
		return nil, err
	}
	h, err := readHeldAgentRemoval(ctx, tx, agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if h.binding.JobID != jobID || !h.deliverable {
		return nil, nil
	}

	var approval agents.AgentRemovalRecoveryApproval
	var actorID, sessionID string
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT p.decision,p.signature,p.decision->>'actorId',p.decision->>'sessionId',p.expires_at
FROM routegate_dispatch.removal_recovery_approvals p
JOIN routegate_dispatch.removal_results e USING (operation_id)
WHERE p.operation_id=$1::uuid AND p.expires_at>clock_timestamp()
AND e.evidence->>'state'='recovery_required'
AND NOT EXISTS (
 SELECT 1 FROM routegate_dispatch.removal_recovery_approvals child WHERE child.previous_attempt_id=p.attempt_id
)`, h.binding.OperationID).Scan(&approval.Decision, &approval.Signature, &actorID, &sessionID, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := lockRemovalDispatchSubject(ctx, tx, actorID, sessionID); err != nil {
		return nil, agents.ErrRemovalExchangeRejected
	}
	var live bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()<$2::timestamptz
AND last_authenticated_heartbeat_at>clock_timestamp()-interval '90 seconds'
FROM public.agents WHERE id=$1::uuid`, agentID, expires).Scan(&live); err != nil {
		return nil, err
	}
	if !live {
		return nil, nil
	}
	return &approval, nil
}

type removalRecoveryObservation struct {
	AttemptID            string            `json:"attemptId"`
	OperationID          string            `json:"operationId"`
	FailureReportDigest  string            `json:"failureReportDigest"`
	CandidateRuntimeHash string            `json:"candidateRuntimeHash"`
	RuntimeState         string            `json:"runtimeState"`
	Generation           RuntimeGeneration `json:"generation"`
	ListenerPort         int               `json:"listenerPort,omitempty"`
	ObservedAtUnixMicros int64             `json:"observedAtUnixMicros"`
}

// AcceptHeldRemovalRecoveryObservation retains diagnostic evidence only.
func (s *Service) AcceptHeldRemovalRecoveryObservation(ctx context.Context, tokenHash, jobID string, data []byte) error {
	var observation removalRecoveryObservation
	if !evidenceID.MatchString(jobID) || len(data) > 16384 || json.Unmarshal(data, &observation) != nil {
		return agents.ErrRemovalExchangeRejected
	}
	wire, err := json.Marshal(observation)
	if err != nil || !samePreparedRemovalJSON(data, wire) {
		return agents.ErrRemovalExchangeRejected
	}
	switch observation.RuntimeState {
	case "running":
		if !validGeneration(observation.Generation) || observation.ListenerPort < 1 || observation.ListenerPort > 65535 {
			return agents.ErrRemovalExchangeRejected
		}
	case "unverified":
		if observation.Generation != (RuntimeGeneration{}) || observation.ListenerPort != 0 {
			return agents.ErrRemovalExchangeRejected
		}
	default:
		return agents.ErrRemovalExchangeRejected
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	approval, err := readLiveHeldRecoveryApproval(ctx, tx, tokenHash, jobID)
	if err != nil {
		return err
	}
	var decision RemovalRecoveryDecision
	if approval == nil || json.Unmarshal(approval.Decision, &decision) != nil ||
		decision.JobID != jobID || observation.AttemptID != decision.AttemptID ||
		observation.OperationID != decision.OperationID || observation.FailureReportDigest != decision.FailureReportDigest ||
		observation.CandidateRuntimeHash != decision.CandidateRuntimeHash ||
		observation.ObservedAtUnixMicros < decision.IssuedAtUnixMicros ||
		observation.ObservedAtUnixMicros >= decision.ExpiresAtUnixMicros {
		return agents.ErrRemovalExchangeRejected
	}
	if _, err := tx.Exec(ctx, `INSERT INTO routegate_dispatch.removal_recovery_observations(attempt_id, observation)
SELECT attempt_id,$2::jsonb FROM routegate_dispatch.removal_recovery_approvals
WHERE attempt_id=$1::uuid AND clock_timestamp()<expires_at AND $3::timestamptz<=clock_timestamp()
ON CONFLICT(attempt_id) DO NOTHING`, decision.AttemptID, wire, time.UnixMicro(observation.ObservedAtUnixMicros)); err != nil {
		return err
	}
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM routegate_dispatch.removal_recovery_observations
WHERE attempt_id=$1::uuid AND observation=$2::jsonb)`, decision.AttemptID, wire).Scan(&exact); err != nil {
		return err
	}
	if !exact {
		return agents.ErrRemovalExchangeRejected
	}
	return tx.Commit(ctx)
}
