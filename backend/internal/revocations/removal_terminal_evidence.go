package revocations

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

const removalVerificationMaxAge = 2 * time.Minute

// RemovalVerificationAuthority is pinned by the protected coordinator outside
// the runtime database. It must use a different key from dispatch approval.
type RemovalVerificationAuthority struct {
	audience string
	key      ed25519.PublicKey
}

func NewRemovalVerificationAuthority(audience string, key ed25519.PublicKey) (RemovalVerificationAuthority, error) {
	if !evidenceID.MatchString(audience) || len(key) != ed25519.PublicKeySize {
		return RemovalVerificationAuthority{}, ErrPreflight
	}
	return RemovalVerificationAuthority{audience: audience, key: bytes.Clone(key)}, nil
}

const (
	RemovalRemainingAccountReconnected = "remaining_account_reconnected"
	RemovalEmptyListenerVerified       = "empty_listener_verified"
)

// RemovalVerificationProof binds the independent traffic observations to one
// exact Agent report. AgentReportDigest uses the v1 canonical JSON digest.
// The verifier holds the pre-removal test stream and tests the cached UUID
// against the same node. No credential or probe transcript is carried here.
type RemovalVerificationProof struct {
	Audience                 string `json:"audience"`
	OperationID              string `json:"operationId"`
	AgentReportDigest        string `json:"agentReportDigest"`
	ObservedAtUnixMicros     int64  `json:"observedAtUnixMicros"`
	OldSessionTerminated     bool   `json:"oldSessionTerminated"`
	CachedCredentialRejected bool   `json:"cachedCredentialRejected"`
	Continuity               string `json:"continuity"`
}

// RemovalTrafficChallenge describes what must be checked for an exact result.
// It carries neither the Agent report itself nor any VPN credential.
type RemovalTrafficChallenge struct {
	Audience               string    `json:"audience"`
	OperationID            string    `json:"operationId"`
	AccountID              string    `json:"accountId"`
	ServerID               string    `json:"serverId"`
	AgentReportDigest      string    `json:"agentReportDigest"`
	ResultReceivedAt       time.Time `json:"resultReceivedAt"`
	ExpectedContinuity     string    `json:"expectedContinuity"`
	TrafficVerifierKeyHash string    `json:"trafficVerifierKeyHash"`
}

type SignedRemovalTrafficProof struct {
	Proof     RemovalVerificationProof `json:"proof"`
	Signature []byte                   `json:"signature"`
}

func (p RemovalVerificationProof) SigningBytes() ([]byte, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]byte("routegate/v1/verify-vless-removal-traffic\x00"), data...), nil
}

// CheckHeldRemovalTerminalEvidence checks the two sources of evidence in one
// read-only snapshot. The eventual terminal writer must repeat the checks
// under its write locks. Success here grants no authority and retains the hold.
func (s *Service) CheckHeldRemovalTerminalEvidence(ctx context.Context, proof RemovalVerificationProof, authority RemovalVerificationAuthority, signature []byte) error {
	if err := verifyRemovalVerificationSignature(proof, authority, signature); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if err := verifyHeldRemovalTerminalEvidence(ctx, tx, proof, authority); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func verifyRemovalVerificationSignature(proof RemovalVerificationProof, authority RemovalVerificationAuthority, signature []byte) error {
	if !evidenceID.MatchString(proof.OperationID) || proof.Audience != authority.audience ||
		!validRemovalHash(proof.AgentReportDigest) || !proof.OldSessionTerminated || !proof.CachedCredentialRejected ||
		len(authority.key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return ErrPreflight
	}
	message, err := proof.SigningBytes()
	if err != nil || !ed25519.Verify(authority.key, message, signature) {
		return ErrPreflight
	}
	return nil
}

func verifyHeldRemovalTerminalEvidence(ctx context.Context, tx pgx.Tx, proof RemovalVerificationProof, authority RemovalVerificationAuthority) error {
	challenge, now, err := readRemovalTrafficChallenge(ctx, tx, proof.OperationID, authority)
	if err != nil || challenge.AgentReportDigest != proof.AgentReportDigest ||
		challenge.ExpectedContinuity != proof.Continuity ||
		!challenge.observationIsCurrent(time.UnixMicro(proof.ObservedAtUnixMicros), now) {
		return ErrPreflight
	}
	return nil
}

// ExportRemovalTrafficChallenge uses the Coordinator's existing read grants.
// It retains the operation hold and performs no terminal writes.
func (c *HeldRemovalCoordinator) ExportRemovalTrafficChallenge(ctx context.Context, operation string) (RemovalTrafficChallenge, error) {
	var zero RemovalTrafficChallenge
	if !evidenceID.MatchString(operation) {
		return zero, ErrPreflight
	}
	tx, err := c.service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback(ctx)
	challenge, _, err := readRemovalTrafficChallenge(ctx, tx, operation, c.verification)
	if err != nil {
		return zero, err
	}
	return challenge, tx.Commit(ctx)
}

func readRemovalTrafficChallenge(ctx context.Context, tx pgx.Tx, operation string, authority RemovalVerificationAuthority) (RemovalTrafficChallenge, time.Time, error) {
	var zero RemovalTrafficChallenge
	var now time.Time
	pinned, err := inspectPreparedRemovalIntegrity(ctx, tx, operation)
	if err != nil {
		return zero, now, ErrPreflight
	}
	held, err := readHeldAgentRemoval(ctx, tx, pinned.AgentID)
	if err != nil || held.binding.OperationID != operation {
		return zero, now, ErrPreflight
	}
	var report, dispatchKey, verificationKey []byte
	var audience string
	var received time.Time
	var remaining bool
	err = tx.QueryRow(ctx, `
SELECT e.evidence, h.verifier_key, h.traffic_verifier_key, h.audience::text, e.received_at, clock_timestamp(),
 jsonb_path_exists(v.rendered_config, '$.singBox.inbounds[*] ? (@.type == "vless").users[0]')
FROM routegate_dispatch.removal_results e
JOIN routegate_dispatch.held_removals h USING(operation_id)
JOIN public.config_versions v ON v.id=h.version_id
WHERE e.operation_id=$1::uuid`, operation).Scan(&report, &dispatchKey, &verificationKey, &audience, &received, &now, &remaining)
	if err != nil || audience != authority.audience || bytes.Equal(dispatchKey, authority.key) || !bytes.Equal(verificationKey, authority.key) {
		return zero, now, ErrPreflight
	}
	if _, err := VerifySuccess(report, held.binding); err != nil {
		return zero, now, ErrPreflight
	}
	digest, err := RuntimeDigest(report)
	if err != nil {
		return zero, now, ErrPreflight
	}
	continuity := RemovalEmptyListenerVerified
	if remaining {
		continuity = RemovalRemainingAccountReconnected
	}
	return RemovalTrafficChallenge{
		Audience: audience, OperationID: operation, AccountID: pinned.AccountID, ServerID: pinned.ServerID,
		AgentReportDigest: digest, ResultReceivedAt: received.UTC(), ExpectedContinuity: continuity,
		TrafficVerifierKeyHash: authority.KeyHash(),
	}, now, nil
}

func (c RemovalTrafficChallenge) observationIsCurrent(observed, now time.Time) bool {
	return !c.ResultReceivedAt.IsZero() && !observed.Before(c.ResultReceivedAt) &&
		!observed.After(now) && now.Sub(observed) <= removalVerificationMaxAge
}

type RemovalTrafficObservation struct {
	Audience, OperationID, AccountID, ServerID string
	ObservedAt                                 time.Time
	OldSessionTerminated, CachedRejected       bool
	Continuity                                 string
}

// SignRemovalTrafficObservation binds an independent operator's observations
// to the exact result. Coordinator separately reloads and checks the result.
func SignRemovalTrafficObservation(c RemovalTrafficChallenge, o RemovalTrafficObservation, key ed25519.PrivateKey, now time.Time) (SignedRemovalTrafficProof, error) {
	var zero SignedRemovalTrafficProof
	if len(key) != ed25519.PrivateKeySize || !o.OldSessionTerminated || !o.CachedRejected ||
		c.Audience != o.Audience || c.OperationID != o.OperationID || c.AccountID != o.AccountID ||
		c.ServerID != o.ServerID || c.ExpectedContinuity != o.Continuity ||
		(o.Continuity != RemovalRemainingAccountReconnected && o.Continuity != RemovalEmptyListenerVerified) ||
		!evidenceID.MatchString(c.OperationID) || !evidenceID.MatchString(c.AccountID) || !evidenceID.MatchString(c.ServerID) ||
		!validRemovalHash(c.AgentReportDigest) || !c.observationIsCurrent(time.UnixMicro(o.ObservedAt.UnixMicro()), now) {
		return zero, ErrPreflight
	}
	authority, err := NewRemovalVerificationAuthority(o.Audience, key.Public().(ed25519.PublicKey))
	if err != nil || authority.KeyHash() != c.TrafficVerifierKeyHash {
		return zero, ErrPreflight
	}
	proof := RemovalVerificationProof{
		Audience: o.Audience, OperationID: o.OperationID, AgentReportDigest: c.AgentReportDigest,
		ObservedAtUnixMicros: o.ObservedAt.UnixMicro(), OldSessionTerminated: true,
		CachedCredentialRejected: true, Continuity: o.Continuity,
	}
	message, err := proof.SigningBytes()
	if err != nil {
		return zero, err
	}
	return SignedRemovalTrafficProof{Proof: proof, Signature: ed25519.Sign(key, message)}, nil
}
