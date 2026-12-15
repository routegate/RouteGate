package revocations

import (
	"context"
	"time"
)

type operatorStatus struct {
	State             string     `json:"state"`
	ServerID          string     `json:"serverId,omitempty"`
	ServerName        string     `json:"serverName,omitempty"`
	BaselineVersionID string     `json:"baselineVersionId,omitempty"`
	BaselineHash      string     `json:"baselineHash,omitempty"`
	OperationID       string     `json:"operationId,omitempty"`
	ApprovalExpiresAt *time.Time `json:"approvalExpiresAt,omitempty"`
}

// readOperatorStatus exposes the applied baseline and the account's own operation.
// The protected issuance transaction writes the bound job atomically. Recognize
// that job as pending verification without giving Manager a new protected grant.
func (s *Service) readOperatorStatus(ctx context.Context, account string) (operatorStatus, error) {
	var result operatorStatus
	if !evidenceID.MatchString(account) {
		return result, ErrPreflight
	}
	err := s.pool.QueryRow(ctx, `
SELECT CASE
         WHEN r.state='confirmed' AND j.status='revocation_confirmed' THEN 'confirmed'
         WHEN j.status='held_for_revocation' THEN 'awaiting_confirmation'
         WHEN r.state='prepared' THEN 'prepared'
         WHEN v.status IN ('active','suspended','revoked')
           AND n.status='active' AND n.deployment_role IN ('vpn','hybrid') AND n.vpn_protocol='vless'
           AND c.status='applied' AND c.applied_at IS NOT NULL THEN 'ready'
         ELSE 'unavailable'
       END,
       COALESCE(n.id::text,''), COALESCE(n.name,''),
       COALESCE(c.id::text,''), COALESCE(c.config_hash,''),
       COALESCE(r.id::text,''), a.expires_at
FROM vpn_accounts v
LEFT JOIN servers n ON n.id=v.server_id
LEFT JOIN config_versions c ON c.id=n.active_config_version_id AND c.server_id=n.id
LEFT JOIN LATERAL (
    SELECT id, state
    FROM vpn_credential_revocations
    WHERE vpn_account_id=v.id AND server_id=n.id
      AND (state='prepared' OR (state='confirmed' AND v.status='revoked' AND EXISTS (
          SELECT 1 FROM vpn_credential_revocation_dispatch_bindings
          WHERE operation_id=vpn_credential_revocations.id AND candidate_version_id=c.id
      )))
    ORDER BY (state='prepared') DESC, created_at DESC, id DESC
    LIMIT 1
) r ON true
LEFT JOIN vpn_credential_revocation_dispatch_bindings b ON b.operation_id=r.id
LEFT JOIN vpn_credential_removal_dispatch_authorizations a ON a.operation_id=r.id
LEFT JOIN config_apply_jobs j ON j.id=b.apply_job_id
    AND j.server_id=n.id AND j.config_version_id=b.candidate_version_id
WHERE v.id=$1::uuid`, account).Scan(
		&result.State, &result.ServerID, &result.ServerName, &result.BaselineVersionID,
		&result.BaselineHash, &result.OperationID, &result.ApprovalExpiresAt,
	)
	if err != nil {
		return operatorStatus{}, err
	}
	if result.State != "ready" {
		result.BaselineVersionID, result.BaselineHash = "", ""
	} else {
		result.OperationID = ""
	}
	if result.State != "prepared" {
		result.ApprovalExpiresAt = nil
	}
	return result, nil
}
