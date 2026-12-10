package revocations

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/ikaevus/routegate/backend/internal/auth"
	"github.com/jackc/pgx/v5"
)

type HeldRemovalDispatch struct {
	VersionID     string
	JobID         string
	VersionNumber int
}

// Adapted from #695 (0161fb3b). No production caller or migration enables this writer.
// IssueHeldRemovalDispatch is for the isolated trusted coordinator connection.
// The ordinary runtime role cannot read or write the issuance schema. A held
// job is invisible to normal Agent polling and has no execution authority.
func (c *HeldRemovalCoordinator) IssueHeldRemovalDispatch(ctx context.Context, operationID, nonce string, signature []byte) (HeldRemovalDispatch, error) {
	s, authority, verification := c.service, c.dispatch, c.verification
	var zero HeldRemovalDispatch
	u, ok := auth.UserFromContext(ctx)
	actorID, actorErr := authenticatedRevocationActor(ctx)
	if !ok || actorErr != nil || actorID != u.ID || !evidenceID.MatchString(operationID) ||
		!validRemovalHash(nonce) || len(authority.key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize ||
		!authority.acceptsVerifier(verification) {
		return zero, ErrPreflight
	}
	pinned, err := s.InspectPreparedRemovalIntegrity(ctx, operationID)
	if err != nil {
		return zero, ErrPreflight
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	node, next, err := lockHeldRemovalServer(ctx, tx, operationID)
	if err != nil || node != pinned.ServerID {
		return zero, ErrPreflight
	}
	digest := sha256.Sum256(signature)
	var receipt HeldRemovalDispatch
	var savedDigest []byte
	var actor, session, savedNonce, audience string
	var savedKey, savedVerificationKey []byte
	err = tx.QueryRow(ctx, `SELECT h.version_id::text,h.job_id::text,h.version_number,h.signature_digest,
 h.audience::text,h.verifier_key,h.traffic_verifier_key,a.actor_user_id::text,a.actor_session_id::text,a.nonce
 FROM routegate_dispatch.held_removals h JOIN vpn_credential_removal_dispatch_authorizations a USING (operation_id)
 WHERE h.operation_id=$1::uuid AND h.server_id=$2::uuid`, operationID, pinned.ServerID).Scan(
		&receipt.VersionID, &receipt.JobID, &receipt.VersionNumber, &savedDigest, &audience, &savedKey, &savedVerificationKey, &actor, &session, &savedNonce)
	if err == nil {
		if actor != u.ID || session != u.SessionID || audience != authority.audience ||
			subtle.ConstantTimeCompare(savedKey, authority.key) != 1 ||
			subtle.ConstantTimeCompare(savedVerificationKey, verification.key) != 1 ||
			subtle.ConstantTimeCompare([]byte(savedNonce), []byte(nonce)) != 1 ||
			subtle.ConstantTimeCompare(savedDigest, digest[:]) != 1 ||
			lockHeldRemovalSubject(ctx, tx, u.ID, u.SessionID) != nil {
			return zero, ErrPreflight
		}
		if err := tx.Commit(ctx); err != nil {
			return zero, err
		}
		return receipt, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrPreflight
	}
	if err := lockHeldRemovalPreparation(ctx, tx, operationID, node, pinned.AgentID); err != nil {
		return zero, ErrPreflight
	}
	if err := lockHeldRemovalSubject(ctx, tx, u.ID, u.SessionID); err != nil {
		return zero, ErrPreflight
	}
	gate, err := validateSignedRemovalDispatchLocked(ctx, tx, pinned, u, nonce, authority, verification, signature, true)
	if err != nil {
		return zero, ErrPreflight
	}
	err = tx.QueryRow(ctx, `SELECT version_id::text, job_id::text, version_number
 FROM routegate_dispatch.issue_held_removal($1::uuid,$2::uuid,$3,$4,$5::uuid,$6::uuid,$7::uuid,$8::uuid,$9::uuid,$10,$11)`,
		operationID, gate.ServerID, next, digest[:], gate.VersionID, gate.JobID,
		u.ID, u.SessionID, authority.audience, []byte(authority.key), []byte(verification.key)).Scan(
		&receipt.VersionID, &receipt.JobID, &receipt.VersionNumber)
	if err != nil {
		return zero, ErrPreflight
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, err
	}
	return receipt, nil
}
