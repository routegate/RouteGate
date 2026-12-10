package revocations

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ConfirmHeldRemoval is an internal operation for the trusted coordinator
// connection. The separately provisioned verifier attests to traffic on the
// exact held operation. An exact retry only returns the existing timestamp.
func (c *HeldRemovalCoordinator) ConfirmHeldRemoval(ctx context.Context, proof RemovalVerificationProof, signature []byte) (time.Time, error) {
	s, authority := c.service, c.verification
	if err := verifyRemovalVerificationSignature(proof, authority, signature); err != nil {
		return time.Time{}, err
	}
	body, err := json.Marshal(proof)
	if err != nil {
		return time.Time{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback(ctx)

	// Agent claim, Agent result and the ordinary runtime writers serialize
	// on the same server row before any terminal changes.
	if _, _, err := lockHeldRemovalServer(ctx, tx, proof.OperationID); err != nil {
		return time.Time{}, err
	}

	var confirmedAt time.Time
	err = tx.QueryRow(ctx, `SELECT confirmed_at FROM routegate_dispatch.confirmed_removals
WHERE operation_id=$1::uuid AND proof=$2::jsonb AND verifier_key=$3 AND signature=$4`,
		proof.OperationID, body, []byte(authority.key), signature).Scan(&confirmedAt)
	if err == nil {
		return confirmedAt, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, err
	}

	// Take the retirement write lock before updates that would themselves take
	// SHARE locks. Revalidate the proof after waiting for those locks.
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT routegate_dispatch.lock_held_retirement($1::uuid)`, proof.OperationID).Scan(&locked); err != nil {
		return time.Time{}, err
	}
	if !locked {
		return time.Time{}, ErrPreflight
	}
	if err := verifyHeldRemovalTerminalEvidence(ctx, tx, proof, authority); err != nil {
		return time.Time{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT routegate_dispatch.confirm_held_removal($1::uuid,$2::jsonb,$3,$4)`,
		proof.OperationID, body, []byte(authority.key), signature).Scan(&confirmedAt); err != nil {
		return time.Time{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, err
	}
	return confirmedAt, nil
}
