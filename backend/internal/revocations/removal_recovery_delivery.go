package revocations

import (
	"context"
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
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &approval, nil
}
