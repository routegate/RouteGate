package db

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/routegate/routegate/backend/internal/auth"
	"github.com/routegate/routegate/backend/internal/revocations"
)

func TestHeldRemovalOperatorRoutes(t *testing.T) {
	manager := os.Getenv("ROUTEGATE_TEST_REMOVAL_COORDINATOR_BINARY")
	migrator := os.Getenv("ROUTEGATE_TEST_REMOVAL_MIGRATOR_BINARY")
	if os.Getenv("ROUTEGATE_TEST_HELD_ROLE_REHEARSAL") != "1" || manager == "" || migrator == "" {
		t.Skip("requires disposable Manager and PostgreSQL binaries")
	}
	pool, admin, _, adminDSN := newHeldRealityDatabase(t, migrator)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	const runtimeUser = "rg140_test_operator_runtime"
	runtime := heldTestLogin(t, ctx, admin, adminDSN, runtimeUser,
		provisionRealityLogin(ctx, migrator, adminDSN, "--create-runtime-role", "--runtime-password-stdin"))
	if err := InstallHeldDispatchSchema(ctx, pool, runtimeUser, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	exchange := heldTestLogin(t, ctx, admin, adminDSN, "rg140_test_operator_exchange",
		provisionRealityLogin(ctx, migrator, adminDSN, "--create-held-exchange-role", "--held-exchange-manager-role", runtimeUser))
	coordinatorPool := heldTestLogin(t, ctx, admin, adminDSN, "rg140_test_operator_coordinator",
		provisionRealityLogin(ctx, migrator, adminDSN, "--create-held-coordinator-role", "--held-coordinator-manager-role", runtimeUser))
	_, _, input, done := prepareRemovalRealityFixture(t, "18443", ctx, pool, cancel)
	defer done()

	connURL, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	connURL.User = url.UserPassword(runtimeUser, runtime.Config().ConnConfig.Password)
	runtimeDSN := connURL.String()
	connURL.User = url.UserPassword(exchange.Config().ConnConfig.User, exchange.Config().ConnConfig.Password)
	exchangeDSN := connURL.String()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: addr})
	direct := proxy.Director
	proxy.Director = func(r *http.Request) {
		direct(r)
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	front := httptest.NewTLSServer(proxy)
	defer front.Close()
	startHeldRealityManager(t, ctx, manager, addr, runtimeDSN, exchangeDSN, front.URL)

	operatorToken := "disposable-operator-token"
	var actor, session string
	if err := pool.QueryRow(ctx, `INSERT INTO users(email,display_name,user_type,status)
		VALUES('revocation-operator@isolated.invalid','Revocation operator','human','active') RETURNING id::text`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO auth_sessions(user_id,token_hash,expires_at)
		VALUES($1::uuid,$2,clock_timestamp()+interval '15 minutes') RETURNING id::text`, actor, auth.TokenHash(operatorToken)).Scan(&session); err != nil {
		t.Fatal(err)
	}

	const base = "/api/v1/credential-revocations"
	call := func(method, path, token string, body, out any, status int) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, method, front.URL+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.StatusCode != status || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("operator response %d, want %d with no-store", res.StatusCode, status)
		}
		if out != nil {
			if err := json.NewDecoder(io.LimitReader(res.Body, 16384)).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}

	prepare := map[string]any{"accountId": input.AccountID, "serverId": input.ServerID, "baselineVersionId": input.BaselineVersionID, "baselineHash": input.BaselineHash, "sharedProcessRestartAcknowledged": true}
	statusPath := base + "/accounts/" + input.AccountID + "/status"
	call("GET", statusPath, "", nil, nil, http.StatusUnauthorized)
	call("POST", base, "", prepare, nil, http.StatusUnauthorized)
	call("POST", base, operatorToken, prepare, nil, http.StatusForbidden)
	if _, err := pool.Exec(ctx, `INSERT INTO user_roles(user_id,role_id) SELECT $1::uuid,id FROM roles WHERE code='super_admin'`, actor); err != nil {
		t.Fatal(err)
	}
	readStatus := func(state, operation string, approved bool) map[string]any {
		t.Helper()
		var status map[string]any
		call("GET", statusPath, operatorToken, nil, &status, http.StatusOK)
		if status["state"] != state || (status["approvalExpiresAt"] != nil) != approved ||
			(operation != "" && status["operationId"] != operation) || status["serverId"] != input.ServerID {
			t.Fatalf("unexpected operator status: %v", status)
		}
		return status
	}
	ready := readStatus("ready", "", false)
	if ready["baselineVersionId"] != input.BaselineVersionID || ready["baselineHash"] != input.BaselineHash {
		t.Fatal("operator status did not return the exact applied baseline")
	}
	prepare["actor"] = actor
	call("POST", base, operatorToken, prepare, nil, http.StatusBadRequest)
	delete(prepare, "actor")
	var prepared revocations.Preparation
	call("POST", base, operatorToken, prepare, &prepared, http.StatusOK)
	if prepared.RequestedBy != actor || prepared.State != "prepared" {
		t.Fatal("wrong actor or preparation state")
	}
	call("POST", base+"/"+prepared.ID+"/cancel", operatorToken, nil, nil, http.StatusOK)
	readStatus("ready", "", false)
	call("POST", base, operatorToken, prepare, &prepared, http.StatusOK)
	readStatus("prepared", prepared.ID, false)
	var preview revocations.PreparedRemovalIntegrity
	call("GET", base+"/"+prepared.ID+"/preview", operatorToken, nil, &preview, http.StatusOK)

	stagePath := base + "/" + prepared.ID + "/stage"
	stage := map[string]any{"candidateHash": preview.BaselineHash, "confirmSharedProcessRestart": true}
	call("POST", stagePath, operatorToken, stage, nil, http.StatusConflict)
	stage["candidateHash"] = preview.CandidateHash
	stage["confirmSharedProcessRestart"] = false
	call("POST", stagePath, operatorToken, stage, nil, http.StatusConflict)
	stage["confirmSharedProcessRestart"] = true
	var decision, repeat revocations.RemovalDispatchDecision
	call("POST", stagePath, operatorToken, stage, &decision, http.StatusOK)
	call("POST", stagePath, operatorToken, stage, &repeat, http.StatusOK)
	if decision != repeat || decision.ActorID != actor || decision.SessionID != session ||
		decision.OperationID != prepared.ID || decision.CandidateHash != preview.CandidateHash ||
		decision.Audience != "" || decision.TrafficVerifierKeyHash != "" {
		t.Fatal("incorrect signing draft or stage retry")
	}
	readStatus("prepared", prepared.ID, true)
	var heldCount int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM routegate_dispatch.held_removals").Scan(&heldCount); err != nil || heldCount != 0 {
		t.Fatal("operator staging dispatched work", err)
	}
	const audience = "00112233-4455-4677-8899-aabbccddeeff"
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "dispatch.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	_, verifier := newHeldRemovalTrafficVerifier(t, audience)
	verifierPublic := hex.EncodeToString(verifier.Public().(ed25519.PublicKey))
	args := []string{"held-sign-dispatch", "--key", keyPath, "--audience", audience,
		"--verifier-public-key", verifierPublic, "--operation", prepared.ID, "--account", input.AccountID,
		"--server", input.ServerID, "--candidate-hash", preview.CandidateHash}
	sign := func(draft revocations.RemovalDispatchDecision, extra ...string) ([]byte, error) {
		t.Helper()
		wire, err := json.Marshal(draft)
		if err != nil {
			t.Fatal(err)
		}
		command := exec.CommandContext(ctx, manager, append(args, extra...)...)
		command.Env = []string{}
		command.Stdin = bytes.NewReader(wire)
		return command.Output()
	}
	reject := func(draft revocations.RemovalDispatchDecision, flags ...string) {
		t.Helper()
		if out, err := sign(draft, flags...); len(out) != 0 || err == nil {
			t.Fatal("signer did not refuse an invalid decision")
		}
	}
	reject(decision)
	reject(decision, "--confirm-shared-restart", "--candidate-hash", preview.BaselineHash)
	reject(decision, "--confirm-shared-restart", "--verifier-public-key", hex.EncodeToString(public))
	expired := decision
	expired.IssuedAtUnixMicros = time.Now().Add(-time.Minute).UnixMicro()
	expired.ExpiresAtUnixMicros = time.Now().Add(-time.Second).UnixMicro()
	reject(expired, "--confirm-shared-restart")
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}
	reject(decision, "--confirm-shared-restart")
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	signed, err := sign(decision, "--confirm-shared-restart")
	if err != nil {
		t.Fatal(err)
	}
	// The signer's process had no database configuration. Only the separate
	// Coordinator invocation receives the restricted issuance credentials.
	connURL.User = url.UserPassword(coordinatorPool.Config().ConnConfig.User, coordinatorPool.Config().ConnConfig.Password)
	cmd := exec.CommandContext(ctx, manager, "held-coordinator", "issue")
	cmd.Env = []string{
		"ROUTEGATE_HELD_COORDINATOR_DATABASE_URL=" + connURL.String(),
		"ROUTEGATE_HELD_COORDINATOR_AUDIENCE=" + audience,
		"ROUTEGATE_HELD_COORDINATOR_DISPATCH_PUBLIC_KEY=" + hex.EncodeToString(public),
		"ROUTEGATE_HELD_COORDINATOR_VERIFIER_PUBLIC_KEY=" + verifierPublic,
	}
	cmd.Stdin = bytes.NewReader(signed)
	output, err := cmd.Output()
	if err != nil {
		t.Fatal("Coordinator did not accept independently signed HTTP draft", err)
	}
	var result revocations.HeldRemovalDispatch
	if err := json.Unmarshal(output, &result); err != nil || result.JobID != decision.ApplyJobID {
		t.Fatal("Coordinator did not issue the exact held job", err)
	}
	readStatus("awaiting_confirmation", prepared.ID, false)
	call("POST", base+"/"+prepared.ID+"/cancel", operatorToken, nil, nil, http.StatusConflict)
	if _, err := pool.Exec(ctx, "UPDATE auth_sessions SET revoked_at=now() WHERE id=$1::uuid", session); err != nil {
		t.Fatal(err)
	}
	call("GET", base+"/"+prepared.ID+"/preview", operatorToken, nil, nil, http.StatusUnauthorized)
}
