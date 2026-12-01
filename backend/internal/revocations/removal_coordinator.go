package revocations

import (
	"crypto/ed25519"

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
