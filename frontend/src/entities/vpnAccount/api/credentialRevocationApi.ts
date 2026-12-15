import { apiGet, apiPost } from '../../../shared/api/client';

const endpoint = '/api/v1/credential-revocations';
const operationPath = (operationId: string) => `${endpoint}/${encodeURIComponent(operationId)}`;

export interface CredentialRevocationStatus {
  state: 'unavailable' | 'ready' | 'prepared' | 'awaiting_confirmation' | 'confirmed';
  serverId?: string;
  serverName?: string;
  baselineVersionId?: string;
  baselineHash?: string;
  operationId?: string;
  approvalExpiresAt?: string;
}

export interface CredentialRevocationPreview {
  operationId: string;
  accountId: string;
  serverId: string;
  baselineVersionId: string;
  baselineHash: string;
  candidateHash: string;
}

interface UnsignedCredentialRevocationDecision {
  operationId: string;
  expiresAtUnixMicros: number;
}

export function getCredentialRevocationStatus(accountId: string) {
  return apiGet<CredentialRevocationStatus>(`${endpoint}/accounts/${encodeURIComponent(accountId)}/status`);
}

export function prepareCredentialRevocation(accountId: string, target: CredentialRevocationStatus) {
  if (!target.serverId || !target.baselineVersionId || !target.baselineHash) {
    throw new Error('Missing applied revocation baseline');
  }
  return apiPost(endpoint, {
    accountId,
    serverId: target.serverId,
    baselineVersionId: target.baselineVersionId,
    baselineHash: target.baselineHash,
    sharedProcessRestartAcknowledged: true,
  });
}

export function getCredentialRevocationPreview(operationId: string) {
  return apiGet<CredentialRevocationPreview>(`${operationPath(operationId)}/preview`);
}

export function stageCredentialRevocation(preview: CredentialRevocationPreview) {
  return apiPost<unknown, UnsignedCredentialRevocationDecision>(`${operationPath(preview.operationId)}/stage`, {
    candidateHash: preview.candidateHash,
    confirmSharedProcessRestart: true,
  });
}

export function cancelCredentialRevocation(operationId: string) {
  return apiPost(`${operationPath(operationId)}/cancel`);
}
