package revocations

import (
	"crypto/ed25519"
	"time"
)

const removalDispatchApprovalLifetime = 2 * time.Minute

// RemovalDispatchReview binds the independent signer's consent to the target
// and candidate reviewed by the operator outside the unsigned request file.
type RemovalDispatchReview struct {
	OperationID, AccountID, ServerID, CandidateHash string
	ConfirmSharedProcessRestart                     bool
}

type SignedRemovalDispatch struct {
	Decision  RemovalDispatchDecision `json:"decision"`
	Signature []byte                  `json:"signature"`
}

// SignReviewedRemovalDispatch signs the canonical Manager draft. Deployment
// identity and verifier key come from the signer's trusted configuration.
// Coordinator independently rechecks the live subject and persisted decision.
func SignReviewedRemovalDispatch(d RemovalDispatchDecision, review RemovalDispatchReview, verifier RemovalVerificationAuthority, key ed25519.PrivateKey, now time.Time) (SignedRemovalDispatch, error) {
	var zero SignedRemovalDispatch
	if !review.ConfirmSharedProcessRestart || d.Audience != "" || d.TrafficVerifierKeyHash != "" ||
		d.OperationID != review.OperationID || d.AccountID != review.AccountID ||
		d.ServerID != review.ServerID || d.CandidateHash != review.CandidateHash || d.AgentGeneration < 1 ||
		len(key) != ed25519.PrivateKeySize {
		return zero, ErrPreflight
	}
	for _, id := range []string{d.OperationID, d.AccountID, d.ServerID, d.AgentID, d.ActorID, d.SessionID,
		d.BaselineVersionID, d.CandidateVersionID, d.ApplyJobID} {
		if !evidenceID.MatchString(id) {
			return zero, ErrPreflight
		}
	}
	for _, hash := range []string{d.BaselineHash, d.BaselineRuntimeHash, d.CandidateHash, d.CandidateRuntimeHash, d.ApprovalNonce} {
		if !validRemovalHash(hash) {
			return zero, ErrPreflight
		}
	}
	issued, expiry := time.UnixMicro(d.IssuedAtUnixMicros), time.UnixMicro(d.ExpiresAtUnixMicros)
	if issued.After(now) || !expiry.After(now) || expiry.Sub(issued) > removalDispatchApprovalLifetime {
		return zero, ErrPreflight
	}
	authority, err := NewRemovalDispatchAuthority(verifier.audience, key.Public().(ed25519.PublicKey))
	if err != nil || !authority.acceptsVerifier(verifier) {
		return zero, ErrPreflight
	}
	d.Audience, d.TrafficVerifierKeyHash = verifier.audience, verifier.KeyHash()
	wire, err := d.SigningBytes()
	if err != nil {
		return zero, err
	}
	return SignedRemovalDispatch{Decision: d, Signature: ed25519.Sign(key, wire)}, nil
}
