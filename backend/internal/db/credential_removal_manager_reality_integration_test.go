package db

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routegate/routegate/backend/internal/agents"
	"github.com/routegate/routegate/backend/internal/auth"
	"github.com/routegate/routegate/backend/internal/revocations"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCredentialRemovalManagerAgentReality(t *testing.T) {
	for _, fault := range []string{"none", "before_result_commit", "after_result_commit", "restart_failure"} {
		t.Run(fault, func(t *testing.T) {
			runCredentialRemovalManagerAgentReality(t, fault)
		})
	}
}

func runCredentialRemovalManagerAgentReality(t *testing.T, fault string) {
	agentBinary, singBox := os.Getenv("ROUTEGATE_TEST_REMOVAL_AGENT_BINARY"), os.Getenv("ROUTEGATE_TEST_SING_BOX")
	if os.Getenv("ROUTEGATE_TEST_HELD_ROLE_REHEARSAL") != "1" || agentBinary == "" || singBox == "" || os.Getenv("ROUTEGATE_TEST_REMOVAL_SYSTEMD") != "1" {
		t.Skip("requires the disposable Manager/Agent systemd runner")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolated systemd test requires root")
	}
	reserved, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	_ = reserved.Close()
	token, err := agents.GenerateAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	migrator := os.Getenv("ROUTEGATE_TEST_REMOVAL_MIGRATOR_BINARY")
	if migrator == "" {
		t.Fatal("disposable Reality scenario requires the dedicated migrator binary")
	}
	pool, admin, ownerDSN, adminDSN := newHeldRealityDatabase(t, migrator)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	const runtimeUser = "rg140_test_issuance_runtime"
	runtime := heldTestLogin(t, ctx, admin, adminDSN, runtimeUser,
		provisionRealityLogin(ctx, migrator, adminDSN, "--create-runtime-role", "--runtime-password-stdin"))
	// An incomplete catalog must fail before installing any protected objects.
	if err := InstallHeldDispatchSchema(ctx, pool, runtimeUser, t.TempDir()); !errors.Is(err, ErrExternalMigrationIncomplete) {
		t.Fatalf("expected protected schema install to reject an incomplete catalog, got %v", err)
	}
	var schemaExists bool
	if err := pool.QueryRow(ctx, "SELECT to_regnamespace('routegate_dispatch') IS NOT NULL").Scan(&schemaExists); err != nil || schemaExists {
		t.Fatal("refused install left a protected schema or could not verify its absence", err)
	}
	runtimeDSN, err := url.Parse(ownerDSN)
	if err != nil {
		t.Fatal("cannot parse disposable PostgreSQL URL")
	}
	runtimeDSN.User = url.UserPassword(runtimeUser, runtime.Config().ConnConfig.Password)
	install := exec.CommandContext(ctx, migrator, "--install-held-dispatch-schema")
	install.Dir = "../.."
	install.Env = []string{
		"ROUTEGATE_MIGRATOR_DATABASE_URL=" + ownerDSN,
		"ROUTEGATE_DATABASE_URL=" + runtimeDSN.String(),
	}
	if err := install.Run(); err != nil {
		t.Fatal("dedicated migrator failed to install protected terminal schema", err)
	}
	if err := CheckHeldDispatchRuntimeIsolation(ctx, runtime); err != nil {
		t.Fatal(err)
	}
	ctx, pool, in, done := prepareRemovalRealityFixture(t, strconv.Itoa(port), ctx, pool, cancel)
	f := dispatchGateFromPreparation(t, ctx, pool, runtime, in, "", done, agents.HashToken(token))
	if _, err := pool.Exec(ctx, `UPDATE agents SET capabilities=capabilities || '{"credentialRemovalV1":true,"runtimeMutationFencingV1":true}'::jsonb WHERE id=$1::uuid`, f.agent); err != nil {
		t.Fatal(err)
	}
	f, authority, decision, private := signedRemovalFixtureFromGate(t, f)
	verifier, verifierPrivate := newHeldRemovalTrafficVerifier(t, decision.Audience)
	decision.TrafficVerifierKeyHash = verifier.KeyHash()
	coordinatorPool := heldTestLogin(t, f.ctx, admin, adminDSN, "rg140_test_held_coordinator",
		provisionRealityLogin(f.ctx, migrator, adminDSN, "--create-held-coordinator-role", "--held-coordinator-manager-role", runtimeUser))
	checkHeldCoordinatorLogin(t, f.ctx, coordinatorPool)
	coordinator := heldRemovalCoordinator(t, coordinatorPool, authority, verifier)
	coordinatorBinary := os.Getenv("ROUTEGATE_TEST_REMOVAL_COORDINATOR_BINARY")
	if coordinatorBinary == "" {
		t.Fatal("disposable Reality scenario requires the Coordinator command")
	}
	coordinatorDSN := *runtimeDSN
	coordinatorCfg := coordinatorPool.Config().ConnConfig
	coordinatorDSN.User = url.UserPassword(coordinatorCfg.User, coordinatorCfg.Password)
	runCoordinatorCommand := func(action string, payload, receipt any, extra ...string) error {
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		cmd := exec.CommandContext(f.ctx, coordinatorBinary, append([]string{"held-coordinator", action}, extra...)...)
		cmd.Env = []string{
			"ROUTEGATE_HELD_COORDINATOR_DATABASE_URL=" + coordinatorDSN.String(),
			"ROUTEGATE_HELD_COORDINATOR_AUDIENCE=" + decision.Audience,
			"ROUTEGATE_HELD_COORDINATOR_DISPATCH_PUBLIC_KEY=" + hex.EncodeToString(private.Public().(ed25519.PublicKey)),
			"ROUTEGATE_HELD_COORDINATOR_VERIFIER_PUBLIC_KEY=" + hex.EncodeToString(verifierPrivate.Public().(ed25519.PublicKey)),
		}
		cmd.Stdin = bytes.NewReader(body)
		out, err := cmd.Output()
		if err != nil {
			return err
		}
		return json.Unmarshal(out, receipt)
	}
	runCoordinator := func(action string, payload, receipt any) error {
		return runCoordinatorCommand(action, payload, receipt)
	}
	exportChallenge := func(challenge *revocations.RemovalTrafficChallenge) error {
		return runCoordinatorCommand("export-traffic-challenge", nil, challenge, decision.OperationID)
	}
	var baseline json.RawMessage
	var publicKey string
	if err := f.pool.QueryRow(f.ctx, `SELECT v.rendered_config,s.reality_public_key FROM servers s
 JOIN config_versions v ON v.id=s.active_config_version_id WHERE s.id=$1::uuid`,
		decision.ServerID).Scan(&baseline, &publicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.StagePreparedCredentialRemoval(f.ctx, f.operation, f.nonce, true); err != nil {
		t.Fatal(err)
	}
	message, err := decision.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	var receipt revocations.HeldRemovalDispatch
	if err := runCoordinator("issue", map[string]any{"decision": decision, "signature": ed25519.Sign(private, message)}, &receipt); err != nil ||
		receipt.JobID != decision.ApplyJobID || receipt.VersionID != decision.CandidateVersionID {
		t.Fatal("Coordinator command did not issue the expected held job", err)
	}
	var challenge revocations.RemovalTrafficChallenge
	if err := exportChallenge(&challenge); err == nil {
		t.Fatal("Coordinator exported a challenge before Agent evidence was committed")
	}
	exchangePool := heldTestLogin(t, f.ctx, admin, adminDSN, "rg140_test_agent_exchange",
		provisionRealityLogin(f.ctx, migrator, adminDSN, "--create-held-exchange-role", "--held-exchange-manager-role", runtimeUser))
	if err := CheckHeldExchangeLogin(f.ctx, exchangePool); err != nil {
		t.Fatal("restricted Agent exchange login refused", err)
	}
	exchange := revocations.NewService(exchangePool)
	exchangeDSN := *runtimeDSN
	exchangeConfig := exchangePool.Config().ConnConfig
	exchangeDSN.User = url.UserPassword(exchangeConfig.User, exchangeConfig.Password)
	managerListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	managerAddr := managerListener.Addr().String()
	_ = managerListener.Close()
	managerURL := &url.URL{Scheme: "http", Host: managerAddr}
	proxy := httputil.NewSingleHostReverseProxy(managerURL)
	direct := proxy.Director
	proxy.Director = func(r *http.Request) {
		direct(r)
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	expectRecovery := fault == "restart_failure"
	var heartbeats, polls, claims, results, approvals, observations atomic.Int32
	var faultInjected atomic.Bool
	httpManager := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/heartbeat":
			heartbeats.Add(1)
		case "/api/v1/agent/tasks/next":
			polls.Add(1)
		case "/api/v1/agent/credential-removals/claim":
			claims.Add(1)
		default:
			if expectRecovery {
				switch r.URL.Path {
				case "/api/v1/agent/credential-removals/" + decision.ApplyJobID + "/recovery-approval":
					if approvals.Add(1) == 1 {
						// Model the Manager before the observation route was introduced.
						http.NotFound(w, r)
						return
					}
					if err := approveRealityRecovery(f, runCoordinator, decision, private); err != nil {
						t.Errorf("failed to issue isolated recovery approval: %v", err)
						w.WriteHeader(http.StatusInternalServerError)
						return
					}
				case "/api/v1/agent/credential-removals/" + decision.ApplyJobID + "/recovery-observation":
					observations.Add(1)
				}
			}
			if strings.HasSuffix(r.URL.Path, "/result") {
				if results.Add(1) == 1 && fault != "none" && !expectRecovery {
					if fault == "after_result_commit" {
						// Commit through the real handler, then hide its acknowledgement.
						committed := httptest.NewRecorder()
						proxy.ServeHTTP(committed, r)
						if committed.Code != http.StatusNoContent {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
					}
					faultInjected.Store(true)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	defer httpManager.Close()
	startHeldRealityManager(t, f.ctx, coordinatorBinary, managerAddr, runtimeDSN.String(), exchangeDSN.String(), httpManager.URL)
	const readbackToken = "isolated-revocation-status-reader"
	if _, err := pool.Exec(f.ctx, `INSERT INTO auth_sessions(user_id,token_hash,expires_at)
		SELECT user_id,$2,expires_at FROM auth_sessions WHERE id=$1::uuid`, f.session, auth.TokenHash(readbackToken)); err != nil {
		t.Fatal(err)
	}
	checkOperatorStatus := func(want string) {
		t.Helper()
		req, err := http.NewRequestWithContext(f.ctx, http.MethodGet,
			httpManager.URL+"/api/v1/credential-revocations/accounts/"+decision.AccountID+"/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+readbackToken)
		response, err := httpManager.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var status struct{ State, OperationID string }
		if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&status); err != nil ||
			response.StatusCode != http.StatusOK || status.State != want || status.OperationID != decision.OperationID {
			t.Fatalf("operator status %d %+v, want %s: %v", response.StatusCode, status, want, err)
		}
	}
	checkOperatorStatus("awaiting_confirmation")
	certFile := filepath.Join(t.TempDir(), "manager-ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpManager.Certificate().Raw})
	if err := os.WriteFile(certFile, cert, 0600); err != nil {
		t.Fatal(err)
	}
	// A local HTTP hop without a trusted HTTPS proxy cannot serve a claim.
	insecure, err := http.NewRequestWithContext(f.ctx, http.MethodPost, managerURL.String()+"/api/v1/agent/credential-removals/claim", nil)
	if err != nil {
		t.Fatal(err)
	}
	insecure.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(insecure)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("Manager accepted an insecure claim: HTTP %d", res.StatusCode)
	}
	// Pin expected data from the real claim; the child claims again over HTTP.
	task, err := exchange.ClaimHeldRemoval(f.ctx, agents.HashToken(token))
	if err != nil || task == nil {
		t.Fatal("initial held claim", err)
	}
	var envelope struct {
		SingBox json.RawMessage `json:"singBox"`
	}
	if err = json.Unmarshal(baseline, &envelope); err != nil {
		t.Fatal(err)
	}
	input := struct {
		ManagerURL, Token  string
		ResultAckFault     string
		RecoveryAudience   string
		RecoveryPublicKey  string
		RecoveryGeneration int64
		Fixture            any
	}{
		ManagerURL: httpManager.URL, Token: token, ResultAckFault: fault,
		Fixture: struct {
			BaselineRuntime json.RawMessage           `json:"baselineRuntime"`
			PublicKey       string                    `json:"publicKey"`
			Task            *agents.AgentDeliveryTask `json:"task"`
		}{envelope.SingBox, publicKey, task},
	}
	if expectRecovery {
		input.RecoveryAudience = decision.Audience
		input.RecoveryPublicKey = hex.EncodeToString(private.Public().(ed25519.PublicKey))
		input.RecoveryGeneration = decision.AgentGeneration
	}
	wire, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(f.ctx, agentBinary, "-test.run=^TestCredentialRemovalRealManagerChild$", "-test.v", "-test.timeout=75s")
	child.Env = append(os.Environ(), "ROUTEGATE_TEST_REMOVAL_MANAGER_CHILD=1", "SSL_CERT_FILE="+certFile)
	child.Stdin = bytes.NewReader(wire)
	out, err := child.CombinedOutput()
	observedAt := time.Now().UTC()
	t.Logf("Runner requests: heartbeat=%d generic=%d claim=%d result=%d", heartbeats.Load(), polls.Load(), claims.Load(), results.Load())
	if err != nil {
		t.Fatalf("isolated Agent/Reality child failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	if expectRecovery {
		if heartbeats.Load() != 4 || polls.Load() != 4 || claims.Load() != 2 || results.Load() != 1 ||
			approvals.Load() != 2 || observations.Load() != 1 || faultInjected.Load() {
			t.Fatal("unexpected requests during recovery observation", heartbeats.Load(), polls.Load(),
				claims.Load(), results.Load(), approvals.Load(), observations.Load())
		}
		assertRealityRecoveryRetained(t, f)
		return
	}
	cycles, deliveries := int32(2), int32(1)
	if fault == "before_result_commit" {
		cycles, deliveries = 3, 2
	}
	if heartbeats.Load() != cycles || polls.Load() != cycles || claims.Load() != cycles || results.Load() != deliveries ||
		faultInjected.Load() != (fault != "none") {
		t.Fatal("Runner replay or result acknowledgement fault counts differ", heartbeats.Load(), polls.Load(), claims.Load(), results.Load())
	}
	// Sign only after the child verified real session termination, cached UUID
	// refusal and survivor traffic. This remains an isolated verifier fixture.
	reference := checkRemovalTerminalEvidence(t, f, revocations.NewService(coordinatorPool), decision.Audience, private, verifierPrivate, verifier)
	if err := exportChallenge(&challenge); err != nil ||
		challenge.Audience != decision.Audience || challenge.AccountID != decision.AccountID ||
		challenge.ServerID != decision.ServerID || challenge.AgentReportDigest != reference.AgentReportDigest {
		t.Fatal("Coordinator did not export the bound Agent result", err)
	}
	keyData, err := x509.MarshalPKCS8PrivateKey(verifierPrivate)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "traffic-verifier.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyData}), 0600); err != nil {
		t.Fatal(err)
	}
	challengeJSON, err := json.Marshal(challenge)
	if err != nil {
		t.Fatal(err)
	}
	runSigner := func(timestamp time.Time, flags ...string) ([]byte, error) {
		args := []string{"held-sign-traffic", "--key", keyPath, "--audience", decision.Audience,
			"--operation", decision.OperationID, "--account", decision.AccountID, "--server", decision.ServerID,
			"--observed-at", timestamp.Format(time.RFC3339Nano), "--old-session-terminated",
			"--continuity", revocations.RemovalRemainingAccountReconnected}
		cmd := exec.CommandContext(f.ctx, coordinatorBinary, append(args, flags...)...)
		cmd.Env = []string{}
		cmd.Stdin = bytes.NewReader(challengeJSON)
		return cmd.Output()
	}
	if wire, err := runSigner(observedAt); err == nil || len(wire) != 0 {
		t.Fatal("signer accepted missing cached credential observation")
	}
	if wire, err := runSigner(challenge.ResultReceivedAt.Add(-time.Second), "--cached-credential-rejected"); err == nil || len(wire) != 0 {
		t.Fatal("signer accepted observation before Agent result")
	}
	signedJSON, err := runSigner(observedAt, "--cached-credential-rejected")
	if err != nil {
		t.Fatal("offline verifier refused independently observed traffic", err)
	}
	var signed revocations.SignedRemovalTrafficProof
	if err := json.Unmarshal(signedJSON, &signed); err != nil {
		t.Fatal(err)
	}
	var retained bool
	if err := f.pool.QueryRow(f.ctx, `SELECT r.state='prepared' AND j.status='held_for_revocation'
 AND s.active_config_version_id=r.baseline_version_id
 AND e.evidence->>'jobId'=h.job_id::text
 AND e.evidence->>'activeRuntimeHash'=r.candidate_runtime_hash
 FROM routegate_dispatch.removal_results e JOIN routegate_dispatch.held_removals h USING(operation_id)
 JOIN vpn_credential_revocations r ON r.id=h.operation_id JOIN config_apply_jobs j ON j.id=h.job_id
 JOIN servers s ON s.id=r.server_id WHERE h.operation_id=$1::uuid`, f.operation).Scan(&retained); err != nil || !retained {
		t.Fatal("Manager did not retain exact evidence, baseline pointer and reservation", err)
	}
	confirm := func() (time.Time, error) {
		var confirmedAt time.Time
		err := runCoordinator("confirm", signed, &confirmedAt)
		return confirmedAt, err
	}
	testRemovalTerminalCommit(t, f, runtime, coordinator, exchange, decision, signed.Proof, signed.Signature, token, confirm)
	checkOperatorStatus("confirmed")
	if err := exportChallenge(&challenge); err == nil {
		t.Fatal("Coordinator exported a new challenge after terminal confirmation")
	}
}

func startHeldRealityManager(t *testing.T, ctx context.Context, binary, addr, runtimeURL, exchangeURL, publicURL string) {
	t.Helper()
	commandCtx, stop := context.WithCancel(ctx)
	manager := exec.CommandContext(commandCtx, binary)
	manager.Dir = "../.."
	manager.Env = []string{
		"ROUTEGATE_ENV=production",
		"ROUTEGATE_HTTP_ADDR=" + addr,
		"ROUTEGATE_PUBLIC_URL=" + publicURL,
		"ROUTEGATE_DATABASE_MIGRATION_MODE=external",
		"ROUTEGATE_DATABASE_URL=" + runtimeURL,
		"ROUTEGATE_HELD_EXCHANGE_DATABASE_URL=" + exchangeURL,
		"ROUTEGATE_MASTER_KEY_FILE=" + filepath.Join(t.TempDir(), "master.key"),
		"ROUTEGATE_GEOIP_ENABLED=false",
	}
	manager.Stderr = io.Discard
	if err := manager.Start(); err != nil {
		stop()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- manager.Wait() }()
	t.Cleanup(func() { stop(); <-done })

	probe := &http.Client{Timeout: 500 * time.Millisecond}
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		select {
		case err := <-done:
			done <- err
			t.Fatal("Manager startup failed", err)
		default:
		}
		res, err := probe.Get("http://" + addr + "/api/admin/health")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("Manager health route did not become ready")
}

func approveRealityRecovery(f dispatchGateFixture, submit func(string, any, any) error, dispatch revocations.RemovalDispatchDecision, signer ed25519.PrivateKey) error {
	var evidence []byte
	var now time.Time
	if err := f.pool.QueryRow(f.ctx, `SELECT evidence,clock_timestamp()
FROM routegate_dispatch.removal_results WHERE operation_id=$1::uuid`, f.operation).Scan(&evidence, &now); err != nil {
		return err
	}
	digest, err := revocations.RuntimeDigest(evidence)
	if err != nil {
		return err
	}
	decision := revocations.RemovalRecoveryDecision{
		Audience: dispatch.Audience, AttemptID: "ddeeff00-1122-4334-8556-778899aabbcc",
		OperationID: f.operation, JobID: dispatch.ApplyJobID, AccountID: dispatch.AccountID,
		ServerID: dispatch.ServerID, AgentID: dispatch.AgentID, AgentGeneration: dispatch.AgentGeneration,
		CandidateVersionID: dispatch.CandidateVersionID, CandidateRuntimeHash: dispatch.CandidateRuntimeHash,
		FailureReportDigest: digest, ActorID: dispatch.ActorID, SessionID: dispatch.SessionID,
		Nonce: strings.Repeat("c", 64), SharedRestartConsent: true,
		IssuedAtUnixMicros: now.UnixMicro(), ExpiresAtUnixMicros: now.Add(45 * time.Second).UnixMicro(),
	}
	message, err := decision.SigningBytes()
	if err != nil {
		return err
	}
	var receipt revocations.RemovalRecoveryApproval
	if err := submit("approve-recovery", map[string]any{"decision": decision, "signature": ed25519.Sign(signer, message)}, &receipt); err != nil {
		return err
	}
	if receipt.AttemptID != decision.AttemptID || receipt.OperationID != decision.OperationID {
		return errors.New("Coordinator command returned the wrong recovery approval")
	}
	return nil
}

func assertRealityRecoveryRetained(t *testing.T, f dispatchGateFixture) {
	t.Helper()
	var retained bool
	if err := f.pool.QueryRow(f.ctx, `SELECT r.state='prepared' AND j.status='held_for_revocation'
 AND s.active_config_version_id=r.baseline_version_id
 AND e.evidence->>'state'='recovery_required' AND e.evidence->>'code'='restart_failed'
 AND o.observation->>'operationId'=h.operation_id::text
 AND o.observation->>'candidateRuntimeHash'=r.candidate_runtime_hash
 AND o.observation->>'failureReportDigest'=a.decision->>'failureReportDigest'
 AND o.observation->>'runtimeState' IN ('running','unverified')
 AND NOT EXISTS (SELECT 1 FROM routegate_dispatch.confirmed_removals c WHERE c.operation_id=h.operation_id)
 FROM routegate_dispatch.removal_recovery_observations o
 JOIN routegate_dispatch.removal_recovery_approvals a USING(attempt_id)
 JOIN routegate_dispatch.removal_results e USING(operation_id)
 JOIN routegate_dispatch.held_removals h USING(operation_id)
 JOIN vpn_credential_revocations r ON r.id=h.operation_id JOIN config_apply_jobs j ON j.id=h.job_id
 JOIN servers s ON s.id=r.server_id WHERE h.operation_id=$1::uuid`, f.operation).Scan(&retained); err != nil || !retained {
		t.Fatal("Manager did not retain the exact diagnostic observation and held baseline", err)
	}
}

func checkRemovalTerminalEvidence(t *testing.T, f dispatchGateFixture, verifierService *revocations.Service, audience string, dispatchKey, private ed25519.PrivateKey, authority revocations.RemovalVerificationAuthority) revocations.RemovalVerificationProof {
	t.Helper()
	var report []byte
	var now time.Time
	if err := f.pool.QueryRow(f.ctx, `SELECT evidence,clock_timestamp()
FROM routegate_dispatch.removal_results WHERE operation_id=$1::uuid`, f.operation).Scan(&report, &now); err != nil {
		t.Fatal(err)
	}
	digest, err := revocations.RuntimeDigest(report)
	if err != nil {
		t.Fatal(err)
	}
	proof := revocations.RemovalVerificationProof{
		Audience: audience, OperationID: f.operation, AgentReportDigest: digest, ObservedAtUnixMicros: now.UnixMicro(),
		OldSessionTerminated: true, CachedCredentialRejected: true, Continuity: revocations.RemovalRemainingAccountReconnected,
	}
	sign := func(p revocations.RemovalVerificationProof, key ed25519.PrivateKey) []byte {
		t.Helper()
		message, err := p.SigningBytes()
		if err != nil {
			t.Fatal(err)
		}
		return ed25519.Sign(key, message)
	}
	if err := verifierService.CheckHeldRemovalTerminalEvidence(f.ctx, proof, authority, sign(proof, private)); err != nil {
		t.Fatal("valid independently signed traffic evidence refused", err)
	}
	dispatchAuthority, err := revocations.NewRemovalVerificationAuthority(audience, dispatchKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifierService.CheckHeldRemovalTerminalEvidence(f.ctx, proof, dispatchAuthority, sign(proof, dispatchKey)); !errors.Is(err, revocations.ErrPreflight) {
		t.Fatal("dispatch signer was allowed to verify its own operation", err)
	}
	otherAuthority, otherKey := newHeldRemovalTrafficVerifier(t, audience)
	if err := verifierService.CheckHeldRemovalTerminalEvidence(f.ctx, proof, otherAuthority, sign(proof, otherKey)); !errors.Is(err, revocations.ErrPreflight) {
		t.Fatal("a verifier not pinned at issuance was allowed to confirm removal", err)
	}
	badSignature := bytes.Clone(sign(proof, private))
	badSignature[0] ^= 1
	if err := verifierService.CheckHeldRemovalTerminalEvidence(f.ctx, proof, authority, badSignature); !errors.Is(err, revocations.ErrPreflight) {
		t.Fatal("tampered traffic signature accepted", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*revocations.RemovalVerificationProof)
	}{
		{"wrong audience", func(p *revocations.RemovalVerificationProof) { p.Audience = f.operation }},
		{"wrong operation", func(p *revocations.RemovalVerificationProof) { p.OperationID = f.agent }},
		{"wrong report", func(p *revocations.RemovalVerificationProof) {
			p.AgentReportDigest = strings.Repeat("0", 64)
			if p.AgentReportDigest == digest {
				p.AgentReportDigest = strings.Repeat("1", 64)
			}
		}},
		{"old session unverified", func(p *revocations.RemovalVerificationProof) { p.OldSessionTerminated = false }},
		{"cached credential unverified", func(p *revocations.RemovalVerificationProof) { p.CachedCredentialRejected = false }},
		{"wrong continuity", func(p *revocations.RemovalVerificationProof) { p.Continuity = revocations.RemovalEmptyListenerVerified }},
		{"future observation", func(p *revocations.RemovalVerificationProof) {
			p.ObservedAtUnixMicros = now.Add(time.Minute).UnixMicro()
		}},
		{"pre-result observation", func(p *revocations.RemovalVerificationProof) {
			p.ObservedAtUnixMicros = now.Add(-time.Minute).UnixMicro()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := proof
			tc.edit(&changed)
			if err := verifierService.CheckHeldRemovalTerminalEvidence(f.ctx, changed, authority, sign(changed, private)); !errors.Is(err, revocations.ErrPreflight) {
				t.Fatal("invalid traffic observation accepted", err)
			}
		})
	}
	return proof
}

func testRemovalTerminalCommit(t *testing.T, f dispatchGateFixture, runtime *pgxpool.Pool, coordinator *revocations.HeldRemovalCoordinator, exchange agents.RemovalTransport, decision revocations.RemovalDispatchDecision, proof revocations.RemovalVerificationProof, signature []byte, token string, confirm func() (time.Time, error)) {
	t.Helper()
	var originalUUID, remainingID, stale, conflictNode string
	var targetTokens int
	if err := f.pool.QueryRow(f.ctx, `SELECT vless_uuid::text FROM vpn_accounts WHERE id=$1::uuid`, decision.AccountID).Scan(&originalUUID); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(f.ctx, `SELECT id::text FROM vpn_accounts WHERE server_id=$1::uuid AND id<>$2::uuid`,
		decision.ServerID, decision.AccountID).Scan(&remainingID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `WITH device AS (
 INSERT INTO vpn_account_devices(vpn_account_id) VALUES($1::uuid) RETURNING id
)
INSERT INTO vpn_subscription_tokens(vpn_account_id,token_hash,device_id)
VALUES ($1::uuid,'terminal-target-legacy',NULL),
       ($1::uuid,'terminal-target-device',(SELECT id FROM device)),
       ($2::uuid,'terminal-survivor',NULL)`, decision.AccountID, remainingID); err != nil {
		t.Fatal(err)
	}

	// The shared Reality fixture already owns a device subscription. Include
	// every active token, not just the two additional tokens above.
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM vpn_subscription_tokens
WHERE vpn_account_id=$1::uuid AND status='active'`, decision.AccountID).Scan(&targetTokens); err != nil || targetTokens < 2 {
		t.Fatal("target subscriptions not prepared", err)
	}

	var denied *pgconn.PgError
	_, err := runtime.Exec(f.ctx, `SELECT routegate_dispatch.confirm_held_removal($1::uuid,'{}'::jsonb,NULL,NULL)`, f.operation)
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("ordinary runtime could invoke terminal writer", err)
	}

	// This Reality fixture has only the source node. Create the independent
	// conflict node here instead of relying on the transfer fixture's target.
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO servers(name,status)
VALUES ('terminal-conflict-node','active') RETURNING id::text`).Scan(&conflictNode); err != nil {
		t.Fatal("create terminal conflict node", err)
	}
	// A stale active version on another node prevents retirement at commit,
	// after the coordinator has attempted all the terminal writes.
	if err := f.pool.QueryRow(f.ctx, `INSERT INTO config_versions(server_id,version,config_hash,status,rendered_config)
VALUES($1::uuid,1,'stale-terminal-test','applied',jsonb_build_object('vpnAccounts',
  jsonb_build_array(jsonb_build_object('vlessUuid',$2::text)))) RETURNING id::text`, conflictNode, originalUUID).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE servers SET active_config_version_id=$2::uuid WHERE id=$1::uuid`, conflictNode, stale); err != nil {
		t.Fatal(err)
	}
	_, err = coordinator.ConfirmHeldRemoval(f.ctx, proof, signature)
	if !errors.As(err, &denied) || denied.Code != "P0141" || denied.Message != "VLESS credential remains in an account, active config, or open job" {
		t.Fatal("expected terminal commit to fail at the retirement fence", err)
	}
	var rolledBack bool
	if err := f.pool.QueryRow(f.ctx, `SELECT r.state='prepared' AND j.status='held_for_revocation'
AND s.active_config_version_id=r.baseline_version_id AND a.vless_uuid=$2::uuid AND a.status=r.account_status
AND (SELECT count(*) FROM vpn_subscription_tokens WHERE vpn_account_id=a.id AND status='active')=$3
AND NOT EXISTS (SELECT 1 FROM routegate_dispatch.confirmed_removals c WHERE c.operation_id=r.id)
AND NOT EXISTS (SELECT 1 FROM routegate_dispatch.retired_vless_credentials x WHERE x.operation_id=r.id)
FROM vpn_credential_revocations r JOIN servers s ON s.id=r.server_id JOIN vpn_accounts a ON a.id=r.vpn_account_id
JOIN routegate_dispatch.held_removals h ON h.operation_id=r.id JOIN config_apply_jobs j ON j.id=h.job_id
WHERE r.id=$1::uuid`, f.operation, originalUUID, targetTokens).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatal("failed confirmation left a partial terminal state", err)
	}
	if _, err := f.pool.Exec(f.ctx, `UPDATE servers SET active_config_version_id=NULL WHERE id=$1::uuid`, conflictNode); err != nil {
		t.Fatal(err)
	}
	// Two callers can race after a coordinator loses its response. Both must
	// read one committed confirmation time and produce one audit transition.
	type confirmation struct {
		at  time.Time
		err error
	}
	start := make(chan struct{})
	outcomes := make(chan confirmation, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			at, err := confirm()
			outcomes <- confirmation{at, err}
		}()
	}
	close(start)
	first, second := <-outcomes, <-outcomes
	if first.err != nil || second.err != nil || first.at.IsZero() || !first.at.Equal(second.at) {
		t.Fatal("concurrent terminal confirmation differs", first.err, second.err)
	}
	confirmed := first.at
	again, err := confirm()
	if err != nil || confirmed.IsZero() || !again.Equal(confirmed) {
		t.Fatal("confirmation replay rewrote its timestamp", err)
	}

	var exact bool
	var report []byte
	if err := f.pool.QueryRow(f.ctx, `SELECT r.state='confirmed' AND j.status='revocation_confirmed'
AND s.active_config_version_id=v.id AND v.status='applied' AND v.pinned AND v.applied_at=c.confirmed_at
AND a.status='revoked' AND a.vless_uuid<>$2::uuid AND x.digest=sha256(uuid_send($2::uuid))
AND (v.client_settings->'accounts' ? ($3::uuid)::text) AND NOT (v.client_settings->'accounts' ? a.id::text)
AND (SELECT count(*) FROM vpn_subscription_tokens WHERE vpn_account_id=a.id AND status='revoked')=$4
AND NOT EXISTS(SELECT 1 FROM vpn_subscription_tokens WHERE vpn_account_id=a.id AND status='active')
AND EXISTS(SELECT 1 FROM vpn_subscription_tokens WHERE vpn_account_id=$3::uuid AND status='active')
AND (SELECT count(*) FROM vpn_credential_revocation_events WHERE operation_id=r.id AND action='confirmed')=1,
e.evidence
FROM vpn_credential_revocations r JOIN servers s ON s.id=r.server_id JOIN vpn_accounts a ON a.id=r.vpn_account_id
JOIN routegate_dispatch.held_removals h ON h.operation_id=r.id JOIN config_apply_jobs j ON j.id=h.job_id
JOIN config_versions v ON v.id=h.version_id JOIN routegate_dispatch.confirmed_removals c ON c.operation_id=r.id
JOIN routegate_dispatch.removal_results e ON e.operation_id=r.id
JOIN routegate_dispatch.retired_vless_credentials x ON x.operation_id=r.id
WHERE r.id=$1::uuid`, f.operation, originalUUID, remainingID, targetTokens).Scan(&exact, &report); err != nil || !exact {
		t.Fatal("terminal state did not agree with evidence, applied membership or subscriptions", err)
	}
	if err := exchange.AcceptHeldRemovalResult(f.ctx, agents.HashToken(token), decision.ApplyJobID, report); err != nil {
		t.Fatal("exact Agent result replay failed after confirmation", err)
	}
	// Trigger lookups must be independent of the runtime session's search_path.
	conn, err := runtime.Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(f.ctx, "SET search_path = pg_catalog"); err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(f.ctx, `UPDATE public.vpn_subscription_tokens SET status='active' WHERE token_hash='terminal-target-legacy'`)
	if !errors.As(err, &denied) || denied.Code != "P0141" {
		t.Fatal("terminal subscription was reactivated while account remained revoked", err)
	}
	_, err = conn.Exec(f.ctx, `UPDATE public.servers SET active_config_version_id=$2::uuid WHERE id=$1::uuid`,
		decision.ServerID, decision.BaselineVersionID)
	if !errors.As(err, &denied) || denied.Code != "P0141" || denied.Message != "retired VLESS credential cannot be used" {
		t.Fatal("old UUID passed the retirement fence after reservation release", err)
	}
	t.Log("terminal rollback, concurrent confirmation, exact replay and retired UUID fence verified")
}
