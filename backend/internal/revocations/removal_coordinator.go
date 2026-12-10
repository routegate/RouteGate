package revocations

import (
	"context"
	"crypto/ed25519"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HeldRemovalCoordinator holds authority for the protected issuance and
// terminal writes. The caller supplies an isolated database pool and trusted
// public keys from deployment configuration, never from request data.
type HeldRemovalCoordinator struct {
	service      *Service
	dispatch     RemovalDispatchAuthority
	verification RemovalVerificationAuthority
}

func NewHeldRemovalCoordinator(pool *pgxpool.Pool, dispatch RemovalDispatchAuthority, verification RemovalVerificationAuthority) (*HeldRemovalCoordinator, error) {
	if pool == nil || len(dispatch.key) != ed25519.PublicKeySize || !dispatch.acceptsVerifier(verification) {
		return nil, ErrPreflight
	}
	return &HeldRemovalCoordinator{
		service:      NewService(pool),
		dispatch:     dispatch,
		verification: verification,
	}, nil
}

func lockHeldRemovalServer(ctx context.Context, tx pgx.Tx, operation string) (string, int, error) {
	var node string
	var next int
	err := tx.QueryRow(ctx, `SELECT server_id::text,next_version FROM routegate_dispatch.lock_held_server($1::uuid)`, operation).Scan(&node, &next)
	return node, next, err
}

func lockHeldRemovalPreparation(ctx context.Context, tx pgx.Tx, operation, node, agent string) error {
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT routegate_dispatch.lock_held_preparation($1::uuid,$2::uuid,$3::uuid)`, operation, node, agent).Scan(&locked); err != nil {
		return err
	}
	if !locked {
		return ErrPreflight
	}
	return nil
}
