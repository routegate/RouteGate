package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/routegate/routegate/backend/internal/db"
	"github.com/routegate/routegate/backend/internal/revocations"
)

func runHeldCoordinator(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	perform, err := parseHeldCoordinatorCommand(args, input)
	if err != nil {
		return err
	}
	audience := os.Getenv("ROUTEGATE_HELD_COORDINATOR_AUDIENCE")
	dispatchKey, err := hex.DecodeString(os.Getenv("ROUTEGATE_HELD_COORDINATOR_DISPATCH_PUBLIC_KEY"))
	if err != nil {
		return errors.New("invalid Coordinator dispatch public key")
	}
	verifierKey, err := hex.DecodeString(os.Getenv("ROUTEGATE_HELD_COORDINATOR_VERIFIER_PUBLIC_KEY"))
	if err != nil {
		return errors.New("invalid Coordinator traffic verifier public key")
	}
	dispatch, err := revocations.NewRemovalDispatchAuthority(audience, ed25519.PublicKey(dispatchKey))
	if err != nil {
		return errors.New("invalid Coordinator audience or dispatch public key")
	}
	verifier, err := revocations.NewRemovalVerificationAuthority(audience, ed25519.PublicKey(verifierKey))
	if err != nil || bytes.Equal(dispatchKey, verifierKey) {
		return errors.New("Coordinator requires an independent traffic verifier public key")
	}
	dsn := os.Getenv("ROUTEGATE_HELD_COORDINATOR_DATABASE_URL")
	if strings.TrimSpace(dsn) == "" {
		return errors.New("Coordinator database URL is required")
	}

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool, err := db.Connect(ctx, dsn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return errors.New("Coordinator database connection failed")
	}
	defer pool.Close()
	if err := db.CheckHeldCoordinatorLogin(ctx, pool); err != nil {
		return errors.New("Coordinator database role or protected schema is invalid")
	}
	coordinator, err := revocations.NewHeldRemovalCoordinator(pool, dispatch, verifier)
	if err != nil {
		return errors.New("invalid Coordinator trust configuration")
	}
	receipt, err := perform(ctx, coordinator)
	if err != nil {
		return errors.New("Coordinator operation refused or its outcome is unconfirmed")
	}
	if err := json.NewEncoder(output).Encode(receipt); err != nil {
		return errors.New("Coordinator committed the operation but its receipt could not be written")
	}
	return nil
}

type heldCoordinatorAction func(context.Context, *revocations.HeldRemovalCoordinator) (any, error)

func parseHeldCoordinatorCommand(args []string, input io.Reader) (heldCoordinatorAction, error) {
	if len(args) == 2 && args[0] == "export-traffic-challenge" {
		return func(ctx context.Context, c *revocations.HeldRemovalCoordinator) (any, error) {
			return c.ExportRemovalTrafficChallenge(ctx, args[1])
		}, nil
	}
	if len(args) != 1 || (args[0] != "issue" && args[0] != "approve-recovery" && args[0] != "confirm") {
		return nil, errors.New("usage: routegate-manager held-coordinator {issue|approve-recovery|confirm|export-traffic-challenge OPERATION}")
	}
	body, err := readHeldInput(input)
	if err != nil {
		return nil, err
	}
	return decodeHeldSubmission(args[0], body)
}

func decodeHeldSubmission(action string, body []byte) (heldCoordinatorAction, error) {
	switch action {
	case "issue":
		var request revocations.SignedRemovalDispatch
		if err := decodeHeldJSON(body, &request); err != nil {
			return nil, err
		}
		return func(ctx context.Context, c *revocations.HeldRemovalCoordinator) (any, error) {
			return c.SubmitHeldRemovalDispatch(ctx, request.Decision, request.Signature)
		}, nil
	case "approve-recovery":
		var request struct {
			Decision  revocations.RemovalRecoveryDecision `json:"decision"`
			Signature []byte                              `json:"signature"`
		}
		if err := decodeHeldJSON(body, &request); err != nil {
			return nil, err
		}
		return func(ctx context.Context, c *revocations.HeldRemovalCoordinator) (any, error) {
			return c.SubmitRemovalRecoveryApproval(ctx, request.Decision, request.Signature)
		}, nil
	case "confirm":
		var request revocations.SignedRemovalTrafficProof
		if err := decodeHeldJSON(body, &request); err != nil {
			return nil, err
		}
		return func(ctx context.Context, c *revocations.HeldRemovalCoordinator) (any, error) {
			return c.ConfirmHeldRemoval(ctx, request.Proof, request.Signature)
		}, nil
	default:
		return nil, errors.New("unknown Coordinator operation")
	}
}

func readHeldInput(input io.Reader) ([]byte, error) {
	const inputLimit = 16 << 10
	body, err := io.ReadAll(io.LimitReader(input, inputLimit+1))
	if err != nil || len(body) > inputLimit {
		return nil, errors.New("invalid held removal input size")
	}
	return body, nil
}

func decodeHeldJSON(body []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid held removal JSON")
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return errors.New("expected one held removal JSON object")
	}
	return nil
}
