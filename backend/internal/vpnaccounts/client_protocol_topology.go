package vpnaccounts

import (
	"context"
	"fmt"

	"github.com/routegate/routegate/backend/internal/platform"
)

type clientProtocolTopologyValidator interface {
	ValidateClientProtocolTopology(context.Context, string, string) error
}

func validateClientProtocolDeploymentRole(protocol, deploymentRole string) error {
	role := platform.EffectiveDeploymentRole(deploymentRole)
	if platform.ProtocolSupportsDeploymentRole(protocol, role) {
		return nil
	}
	return fmt.Errorf("%w: protocol %q is not supported on deployment role %q", ErrClientConnectionUnavailable, protocol, deploymentRole)
}

func validateClientProtocolTopologyForSource(
	ctx context.Context,
	source any,
	subscription SubscriptionProfile,
	profile ClientProfile,
) error {
	if subscription.Server == nil {
		return nil
	}
	validator, ok := source.(clientProtocolTopologyValidator)
	if !ok {
		return nil
	}
	return validator.ValidateClientProtocolTopology(
		ctx,
		subscription.Server.ID,
		resolveEffectiveClientProtocol(profile, subscription.Server),
	)
}

func (r *Repository) ValidateClientProtocolTopology(ctx context.Context, serverID, protocol string) error {
	var deploymentRole string
	if err := r.db.QueryRow(ctx, `
		SELECT deployment_role
		FROM servers
		WHERE id = $1::uuid
	`, serverID).Scan(&deploymentRole); err != nil {
		return err
	}
	return validateClientProtocolDeploymentRole(protocol, deploymentRole)
}
