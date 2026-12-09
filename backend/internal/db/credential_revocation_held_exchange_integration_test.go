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

	"github.com/ikaevus/routegate/backend/internal/agents"
	"github.com/ikaevus/routegate/backend/internal/revocations"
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
	coordinator := heldRemovalCoordinator(t, f.pool, authority, verifier)
	installHeldIssuanceFixture(t, f)
	sql, err := os.ReadFile("testdata/held_dispatch/exchange.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	if recovery {
		sql, err := os.ReadFile("testdata/held_dispatch/recovery.up.sql")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(f.ctx, string(sql)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.svc.StagePreparedCredentialRemoval(f.ctx, f.operation, f.nonce, true); err != nil {
		t.Fatal(err)
	}
	data, err := decision.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.IssueHeldRemovalDispatch(f.ctx, f.operation, f.nonce, ed25519.Sign(private, data)); err != nil {
		t.Fatal(err)
	}
	runtime, _ := heldIssuanceRuntime(t, f)
	unrelatedToken, err := agents.GenerateAgentToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "UPDATE agents SET token_hash=$2 WHERE server_id=$1::uuid", f.target, agents.HashToken(unrelatedToken)); err != nil {
		t.Fatal(err)
	}
	handler := agents.NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), f.pool)
	mux := http.NewServeMux()
	handler.MountHeldRemoval(mux, heldExchangeService(t, f, recovery, false))
	var denied *pgconn.PgError
	if _, err := revocations.NewService(runtime).ClaimHeldRemoval(f.ctx, agents.HashToken(token)); !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("ordinary Manager role must be denied access to the held exchange", err)
	}
	const removalPath = "/api/v1/agent/credential-removals/"
	serve := func(path, bearer string, body []byte, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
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

// This login is limited to the existing Agent exchange transactions in the
// disposable rehearsal. The Coordinator keeps a separate owner connection.
func heldExchangeService(t *testing.T, f dispatchGateFixture, recovery, terminal bool) *revocations.Service {
	t.Helper()
	const role = "rg140_test_agent_exchange"
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(raw[:])
	if _, err := f.pool.Exec(f.ctx, "CREATE ROLE "+role+" LOGIN NOINHERIT PASSWORD '"+password+"'"); err != nil {
		t.Fatal("create disposable exchange login", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := f.pool.Exec(ctx, "DROP OWNED BY "+role+"; DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	})
	if _, err := f.pool.Exec(f.ctx, `
GRANT USAGE ON SCHEMA public, routegate_dispatch TO rg140_test_agent_exchange;
GRANT EXECUTE ON FUNCTION routegate_dispatch.lock_exchange_agent(text),
 routegate_dispatch.lock_exchange_subject(uuid,uuid) TO rg140_test_agent_exchange;
GRANT SELECT (id, server_id, status, credential_generation, last_authenticated_heartbeat_generation,
 last_authenticated_heartbeat_at, capabilities) ON public.agents TO rg140_test_agent_exchange;
GRANT SELECT (id, vless_port, status, active_config_version_id) ON public.servers TO rg140_test_agent_exchange;
GRANT SELECT (id, state, vpn_account_id, server_id, agent_id, agent_credential_generation,
 baseline_version_id, candidate_hash, baseline_runtime_hash, candidate_runtime_hash,
 account_status, candidate_config) ON public.vpn_credential_revocations TO rg140_test_agent_exchange;
GRANT SELECT (operation_id, actor_user_id, actor_session_id, expires_at)
 ON public.vpn_credential_removal_dispatch_authorizations TO rg140_test_agent_exchange;
GRANT SELECT (id, server_id, status, vless_uuid) ON public.vpn_accounts TO rg140_test_agent_exchange;
GRANT SELECT (id, server_id, status, config_hash, rendered_config)
 ON public.config_versions TO rg140_test_agent_exchange;
GRANT SELECT (id, server_id, agent_id, config_version_id, status, action)
 ON public.config_apply_jobs TO rg140_test_agent_exchange;
GRANT SELECT (id, status, user_type) ON public.users TO rg140_test_agent_exchange;
GRANT SELECT (id, user_id, revoked_at, expires_at) ON public.auth_sessions TO rg140_test_agent_exchange;
GRANT SELECT (id, code) ON public.roles, public.permissions TO rg140_test_agent_exchange;
GRANT SELECT (user_id, role_id) ON public.user_roles TO rg140_test_agent_exchange;
GRANT SELECT (role_id, permission_id) ON public.role_permissions TO rg140_test_agent_exchange;
GRANT SELECT (operation_id, job_id, version_id) ON routegate_dispatch.held_removals TO rg140_test_agent_exchange;
GRANT SELECT (operation_id, claimed_at, delivery_expires_at), INSERT (operation_id, delivery_expires_at)
 ON routegate_dispatch.removal_claims TO rg140_test_agent_exchange;
GRANT SELECT (operation_id, evidence), INSERT (operation_id, evidence)
 ON routegate_dispatch.removal_results TO rg140_test_agent_exchange;
`); err != nil {
		t.Fatal("grant claim and result privileges", err)
	}
	if recovery {
		if _, err := f.pool.Exec(f.ctx, `
GRANT SELECT (attempt_id, operation_id, previous_attempt_id, expires_at, decision, signature)
 ON routegate_dispatch.removal_recovery_approvals TO rg140_test_agent_exchange;
GRANT SELECT (attempt_id, observation), INSERT (attempt_id, observation)
 ON routegate_dispatch.removal_recovery_observations TO rg140_test_agent_exchange;
`); err != nil {
			t.Fatal("grant recovery exchange privileges", err)
		}
	}
	if terminal {
		if _, err := f.pool.Exec(f.ctx, `GRANT SELECT (operation_id)
 ON routegate_dispatch.confirmed_removals TO rg140_test_agent_exchange`); err != nil {
			t.Fatal("grant terminal replay read", err)
		}
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("ROUTEGATE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	exchange, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(exchange.Close)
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
	if recovery {
		denied("INSERT INTO routegate_dispatch.removal_recovery_approvals(attempt_id) SELECT NULL::uuid WHERE false")
	}
	if terminal {
		denied("SELECT routegate_dispatch.confirm_held_removal(NULL,NULL,NULL,NULL)")
		denied("INSERT INTO routegate_dispatch.confirmed_removals(operation_id) SELECT NULL::uuid WHERE false")
	}
	return revocations.NewService(exchange)
}
