package db

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/routegate/routegate/backend/internal/agents"
	"github.com/routegate/routegate/backend/internal/revocations"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCredentialRemovalDispatchAdmissionAgentExchange(t *testing.T) {
	t.Run("success", func(t *testing.T) { testHeldRemovalAgentExchange(t, false) })
	t.Run("recovery_required", func(t *testing.T) { testHeldRemovalAgentExchange(t, true) })
}

func testHeldRemovalAgentExchange(t *testing.T, recovery bool) {
	t.Helper()
	if os.Getenv("ROUTEGATE_TEST_HELD_ROLE_REHEARSAL") != "1" {
		t.Skip("disposable role rehearsal is opt-in")
	}
	token, err := agents.GenerateAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	f, authority, decision, private := signedRemovalFixtureWithToken(t, agents.HashToken(token))
	verifier, _ := newHeldRemovalTrafficVerifier(t, decision.Audience)
	decision.TrafficVerifierKeyHash = verifier.KeyHash()
	runtime, runtimeUser := heldIssuanceRuntime(t, f)
	if err := InstallHeldDispatchSchema(f.ctx, f.pool, runtimeUser, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	if err := CheckHeldCoordinatorLogin(f.ctx, f.pool); err == nil {
		t.Fatal("database owner passed Coordinator role admission")
	}
	if err := CheckHeldCoordinatorLogin(f.ctx, runtime); err == nil {
		t.Fatal("ordinary Manager passed Coordinator role admission")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := f.pool.Exec(ctx, "DROP SCHEMA routegate_dispatch CASCADE"); err != nil {
			t.Error(err)
		}
	})
	coordinatorPool := heldTestLogin(t, f.ctx, f.pool, os.Getenv("ROUTEGATE_TEST_DATABASE_URL"), "rg140_test_held_coordinator", func(role, password string) error {
		return ProvisionHeldCoordinatorLogin(f.ctx, f.pool, runtimeUser, "../../migrations", role, password)
	})
	checkHeldCoordinatorLogin(t, f.ctx, coordinatorPool)
	if !recovery {
		checkHeldCoordinatorPrivilegeDrift(t, f.ctx, f.pool, coordinatorPool)
	}
	coordinator := heldRemovalCoordinator(t, coordinatorPool, authority, verifier)
	provision := func(role, password string) error {
		return ProvisionHeldExchangeLogin(f.ctx, f.pool, runtimeUser, "../../migrations", role, password)
	}
	if !recovery {
		checkHeldExchangeProvisioningRefusesPublicGrants(t, f, provision)
	}
	if _, err := f.svc.StagePreparedCredentialRemoval(f.ctx, f.operation, f.nonce, true); err != nil {
		t.Fatal(err)
	}
	data, err := decision.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(private, data)
	badSignature := bytes.Clone(signature)
	badSignature[0] ^= 1
	// A separate Coordinator invocation carries only the signed decision.
	submissionCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := coordinator.SubmitHeldRemovalDispatch(submissionCtx, decision, badSignature); !errors.Is(err, revocations.ErrPreflight) {
		t.Fatal("restricted Coordinator accepted an invalid dispatch signature", err)
	}
	wrongSession := decision
	wrongSession.SessionID = decision.OperationID
	wrongMessage, err := wrongSession.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.SubmitHeldRemovalDispatch(submissionCtx, wrongSession, ed25519.Sign(private, wrongMessage)); !errors.Is(err, revocations.ErrPreflight) {
		t.Fatal("Coordinator accepted a valid signature for a different session", err)
	}
	if _, err := coordinator.SubmitHeldRemovalDispatch(submissionCtx, decision, signature); err != nil {
		t.Fatal(err)
	}
	unrelatedToken, err := agents.GenerateAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE agents SET token_hash=$2 WHERE server_id=$1::uuid", f.target, agents.HashToken(unrelatedToken)); err != nil {
		t.Fatal(err)
	}
	handler := agents.NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), f.pool)
	mux := http.NewServeMux()
	handler.MountHeldRemoval(mux, heldExchangeService(t, f, provision))
	var denied *pgconn.PgError
	if _, err := revocations.NewService(runtime).ClaimHeldRemoval(f.ctx, agents.HashToken(token)); !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("ordinary Manager role must be denied access to the held exchange", err)
	}
	const removalPath = "/api/v1/agent/credential-removals/"
	insecure := httptest.NewRequest(http.MethodPost, removalPath+"claim", nil)
	insecure.Header.Set("Authorization", "Bearer "+token)
	insecure.Header.Set("X-Forwarded-Proto", "https")
	deniedHTTP := httptest.NewRecorder()
	mux.ServeHTTP(deniedHTTP, insecure)
	if deniedHTTP.Code != http.StatusForbidden {
		t.Fatal("exchange accepted a forwarded HTTPS header from a non-loopback peer")
	}
	serve := func(path, bearer string, body []byte, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://routegate.invalid"+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("exchange response status %d, wanted %d with no-store", w.Code, want)
		}
		return w.Body.Bytes()
	}
	claim := func(bearer string) *agents.AgentDeliveryTask {
		t.Helper()
		var response agents.HeldRemovalTaskResponse
		if err := json.Unmarshal(serve(removalPath+"claim", bearer, nil, http.StatusOK), &response); err != nil {
			t.Fatal("invalid claim response")
		}
		return response.Task
	}
	serve(removalPath+"claim", "unknown-agent-token", nil, http.StatusUnauthorized)
	serve(removalPath+"claim", "rg_agent_unknown-fixture-token", nil, http.StatusUnauthorized)
	if claim(token) != nil || claim(unrelatedToken) != nil {
		t.Fatal("task delivered before capability negotiation or to another Agent")
	}
	var port int
	if err := f.pool.QueryRow(f.ctx, "SELECT vless_port FROM servers WHERE id=$1::uuid", decision.ServerID).Scan(&port); err != nil {
		t.Fatal(err)
	}
	report := revocations.CredentialRemovalReport{
		SchemaVersion: 1, JobID: decision.ApplyJobID, OperationID: decision.OperationID,
		ServerID: decision.ServerID, AgentID: decision.AgentID, AccountID: decision.AccountID,
		BaselineVersionID: decision.BaselineVersionID, ConfigVersionID: decision.CandidateVersionID,
		ConfigHash: decision.CandidateHash, BaselineRuntimeHash: decision.BaselineRuntimeHash,
		ActiveRuntimeHash: decision.CandidateRuntimeHash, ListenerPort: port,
		Before: revocations.RuntimeGeneration{InvocationID: strings.Repeat("a", 32), PID: 123, StartedMonotonic: "100"},
		After:  revocations.RuntimeGeneration{InvocationID: strings.Repeat("b", 32), PID: 124, StartedMonotonic: "200"},
		State:  "succeeded", SessionEffect: "shared_process_restart_observed",
	}
	if recovery {
		report.State, report.Code = "recovery_required", "restart_failed"
		report.ActiveRuntimeHash, report.ListenerPort = "", 0
		report.After, report.SessionEffect = revocations.RuntimeGeneration{}, ""
	}
	body, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	path := removalPath + decision.ApplyJobID + "/result"
	serve(path, token, body, http.StatusConflict)
	serve(path, token, bytes.Repeat([]byte("x"), 16385), http.StatusBadRequest)
	if _, err := f.pool.Exec(f.ctx, `UPDATE agents SET capabilities=capabilities ||
 '{"credentialRemovalV1":true,"runtimeMutationFencingV1":true}'::jsonb WHERE id=$1::uuid`, f.agent); err != nil {
		t.Fatal(err)
	}
	task := claim(token)
	if task == nil || task.ID != decision.ApplyJobID || task.Kind != revocations.TaskKindCredentialRemoval ||
		task.CredentialRemoval == nil || task.CredentialRemoval.OperationID != f.operation ||
		task.CredentialRemoval.VLESSUUID == "" || task.ConfigHash != decision.CandidateHash || task.DeliveryExpiresAt == nil {
		t.Fatal("assigned Agent did not receive the exact held task")
	}
	if !reflect.DeepEqual(task, claim(token)) {
		t.Fatal("repeat claim changed the job or its original authority window")
	}
	// Delivery must revalidate the original operator in SQL even though this
	// HTTP request contains only the Agent bearer, no human auth context.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM user_roles WHERE user_id=$1::uuid`, decision.ActorID); err != nil {
		t.Fatal(err)
	}
	serve(removalPath+"claim", token, nil, http.StatusConflict)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO user_roles(user_id,role_id) SELECT $1::uuid,id FROM roles WHERE code='super_admin'`, decision.ActorID); err != nil {
		t.Fatal(err)
	}
	serve(path, unrelatedToken, body, http.StatusConflict)
	serve(removalPath+decision.CandidateVersionID+"/result", token, body, http.StatusConflict)
	serve(path, token, bytes.Replace(body, []byte(`"jobId"`), []byte(`"JobId"`), 1), http.StatusConflict)
	if _, err := f.pool.Exec(f.ctx, `UPDATE agents SET last_authenticated_heartbeat_at=clock_timestamp()-interval '2 minutes' WHERE id=$1::uuid`, f.agent); err != nil {
		t.Fatal(err)
	}
	if claim(token) != nil {
		t.Fatal("expired delivery authority returned the previously claimed task")
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1::uuid", f.session); err != nil {
		t.Fatal(err)
	}
	serve(path, token, body, http.StatusNoContent)
	serve(path, token, body, http.StatusNoContent)
	serve(path, token, bytes.Replace(body, []byte(`"pid":123`), []byte(`"pid":125`), 1), http.StatusConflict)

	var retained bool
	if err := f.pool.QueryRow(f.ctx, `SELECT r.state='prepared' AND j.status='held_for_revocation'
 AND s.active_config_version_id=r.baseline_version_id AND evidence=$2::jsonb
 FROM routegate_dispatch.removal_results e JOIN routegate_dispatch.held_removals h USING(operation_id)
 JOIN vpn_credential_revocations r ON r.id=h.operation_id JOIN config_apply_jobs j ON j.id=h.job_id
 JOIN servers s ON s.id=r.server_id WHERE h.operation_id=$1::uuid`, f.operation, body).Scan(&retained); err != nil || !retained {
		t.Fatal("result changed held state, active config, reservation or retained evidence", err)
	}
	if recovery {
		approvalPath := removalPath + decision.ApplyJobID + "/recovery-approval"
		serve(approvalPath, unrelatedToken, nil, http.StatusNoContent)
		serve(approvalPath, token, nil, http.StatusNoContent)
		testFreshRemovalRecoveryApproval(t, f, coordinator, decision, private, body, func(status int) []byte {
			return serve(approvalPath, token, nil, status)
		}, func(observation []byte, status int) {
			serve(removalPath+decision.ApplyJobID+"/recovery-observation", token, observation, status)
		})
	}
	down, err := os.ReadFile("testdata/held_dispatch/exchange.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, string(down)); err == nil {
		t.Fatal("downgrade erased Agent claim and evidence")
	}
}

func heldExchangeService(t *testing.T, f dispatchGateFixture, provision func(role, password string) error) *revocations.Service {
	t.Helper()
	exchange := heldTestLogin(t, f.ctx, f.pool, os.Getenv("ROUTEGATE_TEST_DATABASE_URL"), "rg140_test_agent_exchange", provision)
	if err := CheckHeldExchangeLogin(f.ctx, exchange); err != nil {
		t.Fatal("restricted Agent exchange login refused", err)
	}
	denied := func(query string) {
		t.Helper()
		_, err := exchange.Exec(f.ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("exchange login must be denied %s, got %v", query, err)
		}
	}
	denied("SELECT routegate_dispatch.issue_held_removal(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)")
	denied("UPDATE public.servers SET active_config_version_id=NULL WHERE false")
	denied("UPDATE public.agents SET credential_generation=0 WHERE false")
	denied("UPDATE public.auth_sessions SET revoked_at=NULL WHERE false")
	denied("DELETE FROM public.role_permissions WHERE false")
	denied("UPDATE public.vpn_credential_revocations SET state='confirmed' WHERE false")
	denied("SELECT token_hash FROM public.agents LIMIT 0")
	denied("INSERT INTO routegate_dispatch.held_removals(operation_id) SELECT NULL::uuid WHERE false")
	denied("UPDATE routegate_dispatch.removal_results SET evidence='{}' WHERE false")
	denied("INSERT INTO routegate_dispatch.removal_recovery_approvals(attempt_id) SELECT NULL::uuid WHERE false")
	denied("SELECT routegate_dispatch.confirm_held_removal(NULL,NULL,NULL,NULL)")
	denied("INSERT INTO routegate_dispatch.confirmed_removals(operation_id) SELECT NULL::uuid WHERE false")
	return revocations.NewService(exchange)
}

func checkHeldCoordinatorLogin(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	if err := CheckHeldCoordinatorLogin(ctx, pool); err != nil {
		t.Fatal("restricted Coordinator login refused", err)
	}
	for _, query := range []string{
		"UPDATE public.vpn_accounts SET status='revoked' WHERE false",
		"UPDATE public.vpn_subscription_tokens SET status='revoked' WHERE false",
		"UPDATE public.servers SET active_config_version_id=NULL WHERE false",
		"UPDATE public.auth_sessions SET revoked_at=NULL WHERE false",
		"SELECT token_hash FROM public.auth_sessions LIMIT 0",
		"SELECT token_hash FROM public.agents LIMIT 0",
		"INSERT INTO routegate_dispatch.held_removals(operation_id) SELECT NULL::uuid WHERE false",
		"INSERT INTO routegate_dispatch.confirmed_removals(operation_id) SELECT NULL::uuid WHERE false",
		"INSERT INTO routegate_dispatch.removal_results(operation_id) SELECT NULL::uuid WHERE false",
	} {
		_, err := pool.Exec(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("Coordinator login must be denied %s, got %v", query, err)
		}
	}
}

// Revalidate the actual deployed role, not just its initial provisioning.
func checkHeldCoordinatorPrivilegeDrift(t *testing.T, ctx context.Context, admin, coordinator *pgxpool.Pool) {
	t.Helper()
	const role = "rg140_test_held_coordinator"
	for _, tc := range []struct {
		name, change, restore string
	}{
		{"agent bearer lookup", "GRANT EXECUTE ON FUNCTION routegate_dispatch.lock_exchange_agent(text) TO ", "REVOKE EXECUTE ON FUNCTION routegate_dispatch.lock_exchange_agent(text) FROM "},
		{"Agent token hash", "GRANT SELECT (token_hash) ON public.agents TO ", "REVOKE SELECT (token_hash) ON public.agents FROM "},
		{"human session token hash", "GRANT SELECT (token_hash) ON public.auth_sessions TO ", "REVOKE SELECT (token_hash) ON public.auth_sessions FROM "},
		{"missing required lock", "REVOKE EXECUTE ON FUNCTION routegate_dispatch.lock_held_retirement(uuid) FROM ", "GRANT EXECUTE ON FUNCTION routegate_dispatch.lock_held_retirement(uuid) TO "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := admin.Exec(ctx, tc.change+role); err != nil {
				t.Fatal(err)
			}
			admissionErr := CheckHeldCoordinatorLogin(ctx, coordinator)
			if _, err := admin.Exec(ctx, tc.restore+role); err != nil {
				t.Fatal(err)
			}
			if admissionErr == nil {
				t.Fatal("Coordinator admission accepted altered privileges")
			}
			if err := CheckHeldCoordinatorLogin(ctx, coordinator); err != nil {
				t.Fatal("Coordinator admission did not recover after restoring grants", err)
			}
		})
	}
}

func heldTestLogin(t *testing.T, ctx context.Context, admin *pgxpool.Pool, databaseURL, role string, provision func(role, password string) error) *pgxpool.Pool {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(raw[:])
	if err := provision(role, password); err != nil {
		t.Fatal("create disposable login", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP OWNED BY "+role+"; DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	})
	if err := provision(role, strings.Repeat("b", 64)); err == nil {
		t.Fatal("provisioning adopted an existing login")
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	login, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(login.Close)
	if err := login.Ping(ctx); err != nil {
		t.Fatal("original login credentials failed after the duplicate provisioning attempt", err)
	}
	return login
}

// Refusals must leave a role name available for a clean retry.
func checkHeldExchangeProvisioningRefusesPublicGrants(t *testing.T, f dispatchGateFixture, provision func(role, password string) error) {
	t.Helper()
	const role = "rg140_test_agent_exchange"
	if _, err := f.pool.Exec(f.ctx, "GRANT UPDATE (credential_generation) ON public.agents TO PUBLIC"); err != nil {
		t.Fatal(err)
	}
	err := provision(role, strings.Repeat("a", 64))
	if _, revokeErr := f.pool.Exec(f.ctx, "REVOKE UPDATE (credential_generation) ON public.agents FROM PUBLIC"); revokeErr != nil {
		t.Fatal(revokeErr)
	}
	if err == nil || !strings.Contains(err.Error(), "PUBLIC privileges exceed") {
		t.Fatal("exchange provisioning must reject a PUBLIC column grant", err)
	}
}
