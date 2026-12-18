package db

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/routegate/routegate/backend/internal/agents"
	"github.com/routegate/routegate/backend/internal/auth"
	"github.com/routegate/routegate/backend/internal/revocations"
)

func testFreshRemovalRecoveryApproval(t *testing.T, f dispatchGateFixture, coordinator *revocations.HeldRemovalCoordinator, dispatch revocations.RemovalDispatchDecision, signer ed25519.PrivateKey, failure []byte, getApproval func(int) []byte, submitObservation func([]byte, int)) {
	t.Helper()
	user, _ := auth.UserFromContext(f.ctx)
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO auth_sessions(user_id,token_hash,expires_at)
VALUES($1::uuid,'fresh-removal-recovery-subject',clock_timestamp()+interval '1 hour')
RETURNING id::text`, user.ID).Scan(&user.SessionID); err != nil {
		t.Fatal(err)
	}
	ctx := auth.ContextWithUser(f.ctx, user)
	if _, err := f.pool.Exec(ctx, `UPDATE agents SET last_authenticated_heartbeat_at=clock_timestamp() WHERE id=$1::uuid`, f.agent); err != nil {
		t.Fatal(err)
	}
	digest, err := revocations.RuntimeDigest(failure)
	if err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err := f.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	d := revocations.RemovalRecoveryDecision{
		Audience: dispatch.Audience, AttemptID: "ddeeff00-1122-4334-8556-778899aabbcc",
		OperationID: f.operation, JobID: dispatch.ApplyJobID, AccountID: dispatch.AccountID,
		ServerID: dispatch.ServerID, AgentID: dispatch.AgentID, AgentGeneration: dispatch.AgentGeneration,
		CandidateVersionID: dispatch.CandidateVersionID, CandidateRuntimeHash: dispatch.CandidateRuntimeHash,
		FailureReportDigest: digest, ActorID: user.ID, SessionID: user.SessionID,
		Nonce: strings.Repeat("b", 64), SharedRestartConsent: true,
		IssuedAtUnixMicros: now.UnixMicro(), ExpiresAtUnixMicros: now.Add(90 * time.Second).UnixMicro(),
	}
	sign := func(value revocations.RemovalRecoveryDecision) []byte {
		t.Helper()
		message, err := value.SigningBytes()
		if err != nil {
			t.Fatal(err)
		}
		return ed25519.Sign(signer, message)
	}
	reject := func(ctx context.Context, value revocations.RemovalRecoveryDecision, signature []byte) {
		t.Helper()
		if got, err := coordinator.IssueRemovalRecoveryApproval(ctx, value, signature); !errors.Is(err, revocations.ErrPreflight) || got != (revocations.RemovalRecoveryApproval{}) {
			t.Fatal("invalid recovery approval accepted", got, err)
		}
	}
	reject(f.ctx, d, sign(d))
	originalMessage, _ := dispatch.SigningBytes()
	reject(ctx, d, ed25519.Sign(signer, originalMessage))
	for _, edit := range []func(*revocations.RemovalRecoveryDecision){
		func(d *revocations.RemovalRecoveryDecision) { d.SharedRestartConsent = false },
		func(d *revocations.RemovalRecoveryDecision) { d.Nonce = f.nonce },
		func(d *revocations.RemovalRecoveryDecision) { d.FailureReportDigest = strings.Repeat("0", 64) },
		func(d *revocations.RemovalRecoveryDecision) { d.AgentGeneration++ },
		func(d *revocations.RemovalRecoveryDecision) { d.JobID = d.AccountID },
		func(d *revocations.RemovalRecoveryDecision) {
			d.ExpiresAtUnixMicros = now.Add(-time.Minute).UnixMicro()
		},
		func(d *revocations.RemovalRecoveryDecision) {
			d.ExpiresAtUnixMicros = now.Add(2 * time.Minute).UnixMicro()
		},
		func(d *revocations.RemovalRecoveryDecision) { d.PreviousAttemptID = d.AccountID },
	} {
		bad := d
		edit(&bad)
		reject(ctx, bad, sign(bad))
	}
	// Time is checked after lock waits. A valid decision at request start
	// cannot create consent after its deadline while waiting for the node.
	blocker, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(ctx)
	if _, err := blocker.Exec(ctx, "SELECT id FROM servers WHERE id=$1::uuid FOR UPDATE", d.ServerID); err != nil {
		t.Fatal(err)
	}
	expiring := d
	expiring.AttemptID = "99887766-5544-4322-8100-ffeeddccbbaa"
	expiring.ExpiresAtUnixMicros = time.Now().Add(300 * time.Millisecond).UnixMicro()
	waited := make(chan error, 1)
	go func() {
		_, err := coordinator.IssueRemovalRecoveryApproval(ctx, expiring, sign(expiring))
		waited <- err
	}()
	var waiting bool
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && !waiting; {
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
WHERE $1::integer=ANY(pg_blocking_pids(pid)))`, int32(blocker.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if delay := time.Until(time.UnixMicro(expiring.ExpiresAtUnixMicros)); delay > 0 {
		time.Sleep(delay)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-waited; !waiting || !errors.Is(err, revocations.ErrPreflight) {
		t.Fatal("approval deadline did not survive the node lock wait", waiting, err)
	}
	signature := sign(d)
	type outcome struct {
		approval revocations.RemovalRecoveryApproval
		err      error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			approval, err := coordinator.IssueRemovalRecoveryApproval(ctx, d, signature)
			results <- outcome{approval, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.approval != second.approval ||
		first.approval.AttemptID != d.AttemptID || !first.approval.ExpiresAt.Equal(time.UnixMicro(d.ExpiresAtUnixMicros)) {
		t.Fatal("concurrent approval changed the deadline or appended duplicate authority", first, second)
	}
	var delivered agents.AgentRemovalRecoveryApproval
	if err := json.Unmarshal(getApproval(http.StatusOK), &delivered); err != nil {
		t.Fatal(err)
	}
	var wire revocations.RemovalRecoveryDecision
	if err := json.Unmarshal(delivered.Decision, &wire); err != nil || wire != d || !bytes.Equal(delivered.Signature, signature) {
		t.Fatal("Agent received different recovery consent", err)
	}
	observation := map[string]any{
		"attemptId": d.AttemptID, "operationId": d.OperationID,
		"failureReportDigest": d.FailureReportDigest, "candidateRuntimeHash": d.CandidateRuntimeHash,
		"runtimeState": "unverified", "generation": revocations.RuntimeGeneration{},
		"observedAtUnixMicros": d.IssuedAtUnixMicros,
	}
	encodeObservation := func() []byte {
		t.Helper()
		wire, err := json.Marshal(observation)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	original := encodeObservation()
	observation["attemptId"] = d.JobID
	submitObservation(encodeObservation(), http.StatusConflict)
	observation["attemptId"] = d.AttemptID
	submitObservation(original, http.StatusNoContent)
	submitObservation(original, http.StatusNoContent)
	observation["observedAtUnixMicros"] = d.IssuedAtUnixMicros + 1
	submitObservation(encodeObservation(), http.StatusConflict)
	replacement := d
	replacement.AttemptID = "11223344-5566-4788-899a-bbccddeeff00"
	replacement.PreviousAttemptID = d.AttemptID
	replacement.Nonce = strings.Repeat("c", 64)
	reject(ctx, replacement, sign(replacement))

	var unchanged bool
	if err := f.pool.QueryRow(ctx, `SELECT r.state='prepared' AND j.status='held_for_revocation'
AND s.active_config_version_id=r.baseline_version_id AND a.expires_at=$2 AND a.nonce=$3
AND (SELECT count(*) FROM routegate_dispatch.removal_recovery_approvals WHERE operation_id=r.id)=1
AND (SELECT count(*) FROM routegate_dispatch.removal_claims WHERE operation_id=r.id)=1
AND EXISTS (SELECT 1 FROM routegate_dispatch.removal_recovery_observations WHERE attempt_id=$4::uuid AND observation=$5::jsonb)
FROM vpn_credential_revocations r JOIN routegate_dispatch.held_removals h ON h.operation_id=r.id
JOIN config_apply_jobs j ON j.id=h.job_id JOIN servers s ON s.id=r.server_id
JOIN vpn_credential_removal_dispatch_authorizations a ON a.operation_id=r.id
WHERE r.id=$1::uuid`, f.operation, time.UnixMicro(dispatch.ExpiresAtUnixMicros), f.nonce, d.AttemptID, original).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("new consent changed the original operation, nonce, expiry or reservation", err)
	}
	if _, err := f.pool.Exec(ctx, "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1::uuid", user.SessionID); err != nil {
		t.Fatal(err)
	}
	reject(ctx, d, signature)
	getApproval(http.StatusConflict)
	submitObservation(original, http.StatusConflict)
}
