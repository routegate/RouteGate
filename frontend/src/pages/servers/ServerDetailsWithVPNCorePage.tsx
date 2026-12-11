import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { getConfigVersions, getServer } from '../../entities/server/api/serverApi';
import {
  createVPNCoreInstallation,
  createVPNCoreOperation,
  getVPNCoreInstallation,
  getVPNCoreOperation,
  type VPNCoreOperation,
} from '../../entities/server/api/vpnCoreApi';
import { ApiError } from '../../shared/api/client';
import { getCurrentLocale } from '../../shared/i18n/i18n';
import { parseVPNCoreStatus } from '../../entities/server/model/vpnCoreStatus';
import { ServerDetailsPage as LegacyServerDetailsPage } from './ServerDetailsLegacyPage';
import { getVPNCoreMessages } from './vpnCoreMessages';

function valueOrFallback(value: string | null | undefined, fallback: string): string {
  return value?.trim() ? value : fallback;
}

function formatDate(value: string | null | undefined, fallback: string): string {
  if (!value) return fallback;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function supportedOperations(capabilities?: Record<string, unknown>): Set<VPNCoreOperation> {
  const value = capabilities?.vpnCoreServiceOperations;
  if (!Array.isArray(value)) return new Set();
  return new Set(value.filter((item): item is VPNCoreOperation =>
    item === 'start' || item === 'stop' || item === 'restart'));
}

function supportsInstallation(capabilities?: Record<string, unknown>): boolean {
  const value = capabilities?.vpnCoreInstallationOperations;
  return Array.isArray(value) && value.includes('install_sing_box');
}

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message.trim() ? error.message : fallback;
}

function inventoryGuidance(nextAction: string) {
  const russian = getCurrentLocale() === 'ru';
  switch (nextAction) {
    case 'restore_connection':
      return russian
        ? {
            title: 'Следующее действие: восстановить связь с Agent',
            description: 'Agent зарегистрирован, но Manager сейчас не получает heartbeat. Проверьте службу RouteGate Agent и сетевую доступность узла, затем обновите состояние.',
            action: 'Проверить снова',
          }
        : {
            title: 'Next action: restore the Agent connection',
            description: 'The Agent is registered, but Manager is not receiving a current heartbeat. Check the RouteGate Agent service and node network path, then refresh the state.',
            action: 'Check again',
          };
    case 'review_compatibility':
      return russian
        ? {
            title: 'Следующее действие: проверить совместимость Agent',
            description: 'Manager обнаружил несовместимость протокола или версии Agent. Проверьте технические сведения ниже и обновите Agent или Manager до совместимой версии перед deploy.',
            action: 'Обновить состояние',
          }
        : {
            title: 'Next action: review Agent compatibility',
            description: 'Manager detected an Agent protocol or version compatibility issue. Review the technical details below and update Agent or Manager before deployment.',
            action: 'Refresh state',
          };
    case 'review_capabilities':
      return russian
        ? {
            title: 'Следующее действие: проверить возможности Agent',
            description: 'Agent не передал полный набор управляемых возможностей. Проверьте технические сведения и версию Agent перед выполнением VPN-действий.',
            action: 'Обновить состояние',
          }
        : {
            title: 'Next action: review Agent capabilities',
            description: 'The Agent has not reported the complete managed capability set. Review its technical details and version before running VPN actions.',
            action: 'Refresh state',
          };
    default:
      return null;
  }
}

export function ServerDetailsWithVPNCorePage() {
  const { serverId } = useParams();
  return <ServerWorkspace key={serverId} />;
}

function ServerWorkspace() {
  const { serverId } = useParams<{ serverId: string }>();
  const [activeOperation, setActiveOperation] = useState<{
    operation: VPNCoreOperation;
    jobId: string;
    startedAt: number;
  } | null>(null);
  const [operationFailure, setOperationFailure] = useState<string | null>(null);
  const [installationJobId, setInstallationJobId] = useState<string | null>(null);
  const [installationFailureCode, setInstallationFailureCode] = useState<string | null>(null);
  const text = getVPNCoreMessages(getCurrentLocale());

  const serverQuery = useQuery({
    queryKey: ['server', serverId],
    queryFn: () => getServer(serverId ?? ''),
    enabled: Boolean(serverId),
    refetchInterval: activeOperation || installationJobId ? 2_000 : 30_000,
  });

  const operationMutation = useMutation({
    mutationFn: (operation: VPNCoreOperation) => createVPNCoreOperation(serverId ?? '', operation),
    onSuccess: ({ job }, operation) => {
      setOperationFailure(null);
      setActiveOperation({ operation, jobId: job.id, startedAt: Date.now() });
      void serverQuery.refetch();
    },
    onError: (error) => {
      setOperationFailure(errorMessage(error, text.operationFailed));
    },
  });

  const operationQuery = useQuery({
    queryKey: ['vpn-core-operation', serverId, activeOperation?.jobId],
    queryFn: () => getVPNCoreOperation(serverId ?? '', activeOperation?.jobId ?? ''),
    enabled: Boolean(serverId && activeOperation?.jobId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'failed' || status === 'succeeded' ? false : 2_000;
    },
  });

  const installationMutation = useMutation({
    mutationFn: () => createVPNCoreInstallation(serverId ?? ''),
    onSuccess: ({ job }) => {
      setInstallationFailureCode(null);
      setInstallationJobId(job.id);
      void serverQuery.refetch();
    },
    onError: (error) => {
      setInstallationFailureCode(error instanceof ApiError ? error.code ?? 'installation_failed' : 'installation_failed');
    },
  });

  const installationQuery = useQuery({
    queryKey: ['vpn-core-installation', serverId, installationJobId],
    queryFn: () => getVPNCoreInstallation(serverId ?? '', installationJobId ?? ''),
    enabled: Boolean(serverId && installationJobId),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === 'failed' || status === 'succeeded' ? false : 2_000;
    },
  });

  const server = serverQuery.data;
  const agent = server?.agent;
  const status = parseVPNCoreStatus(agent?.capabilities);
  const hostsVPNPlane = Boolean(server && server.deploymentRole !== 'management');
  const isDisconnected = !agent || server?.inventory.connectionState !== 'online';
  const guidance = server ? inventoryGuidance(server.inventory.nextAction) : null;
  const operations = useMemo(() => supportedOperations(agent?.capabilities), [agent?.capabilities]);
  const controlsSupported = operations.size > 0;
  const installationSupported = supportsInstallation(agent?.capabilities);
  const configQuery = useQuery({
    queryKey: ['server-config-versions', serverId],
    queryFn: () => getConfigVersions(serverId ?? ''),
    enabled: Boolean(serverId && status?.installed),
  });

  useEffect(() => {
    if (!activeOperation) return;

    if (operationQuery.isError) {
      setOperationFailure(text.operationFailed);
      setActiveOperation(null);
      return;
    }

    const job = operationQuery.data;
    if (!job) return;

    if (job.status === 'failed') {
      setOperationFailure(text.operationFailed);
      setActiveOperation(null);
      void serverQuery.refetch();
      return;
    }

    if (job.status !== 'succeeded') return;

    void serverQuery.refetch();
    const reachedExpectedState =
      (activeOperation.operation === 'stop' && status?.state === 'stopped')
      || ((activeOperation.operation === 'start' || activeOperation.operation === 'restart') && status?.state === 'running');

    if (reachedExpectedState) {
      setActiveOperation(null);
      return;
    }

    if (Date.now() - activeOperation.startedAt > 30_000) {
      setOperationFailure(text.operationFailed);
      setActiveOperation(null);
    }
  }, [activeOperation, operationQuery.data, operationQuery.isError, status?.state]);

  useEffect(() => {
    const job = installationQuery.data;
    if (!installationJobId || !job) return;
    if (job.status === 'failed') {
      setInstallationFailureCode(
        typeof job.errorMessage === 'string' && job.errorMessage.trim()
          ? job.errorMessage.trim()
          : 'installation_failed',
      );
      setInstallationJobId(null);
      return;
    }
    if (job.status === 'succeeded') {
      void serverQuery.refetch();
      if (status?.installed) {
        setInstallationJobId(null);
      }
    }
  }, [installationJobId, installationQuery.data?.status, status?.installed]);

  let title = text.unknownTitle;
  let description = text.unknownDescription;
  let badgeLabel = title;
  let tone = 'unknown';
  let canRetry = true;

  if (isDisconnected) {
    title = text.connectedFirst;
    description = text.connectedFirstDescription;
    badgeLabel = text.unavailableStatus;
    tone = 'pending';
    canRetry = false;
  } else if (!status) {
    title = text.legacyTitle;
    description = text.legacyDescription;
    badgeLabel = text.legacyStatus;
    tone = 'pending';
    canRetry = false;
  } else {
    tone = status.state;
    switch (status.state) {
      case 'not_installed':
        title = text.notInstalledTitle;
        description = text.notInstalledDescription;
        break;
      case 'running':
        title = text.runningTitle;
        description = text.runningDescription;
        break;
      case 'stopped':
        title = text.stoppedTitle;
        description = text.stoppedDescription;
        break;
      case 'failed':
      case 'degraded':
        title = text.failedTitle;
        description = text.failedDescription;
        break;
      case 'installed':
        title = text.installedTitle;
        description = text.installedDescription;
        break;
      default:
        break;
    }
    badgeLabel = title;
    canRetry = status.state === 'failed' || status.state === 'degraded' || status.state === 'unknown';
  }

  const installationJob = installationQuery.data;
  const installationBusy = installationMutation.isPending || installationJobId !== null;
  const busy = operationMutation.isPending || activeOperation !== null || installationBusy;

  const runOperation = (operation: VPNCoreOperation) => {
    if (operation === 'stop' && !window.confirm(text.confirmStop)) return;
    operationMutation.reset();
    setOperationFailure(null);
    operationMutation.mutate(operation);
  };

  const runInstallation = () => {
    if (!window.confirm(text.confirmInstall)) return;
    installationMutation.reset();
    setInstallationFailureCode(null);
    installationMutation.mutate();
  };

  const installationError = (() => {
    const code = installationQuery.isError ? 'installation_failed' : installationFailureCode;
    switch (code) {
      case 'agent_installation_unsupported':
        return text.installationUnsupported;
      case 'unsupported_platform':
      case 'unsupported_distribution':
      case 'unsupported_architecture':
        return text.unsupportedPlatform;
      case 'repository_configuration_failed':
      case 'signing_key_download_failed':
      case 'signing_key_download_timeout':
      case 'signing_key_conflict':
      case 'repository_source_conflict':
        return text.repositoryConfigurationFailed;
      case 'package_index_refresh_failed':
      case 'package_installation_failed':
      case 'pinned_package_unavailable':
      case 'package_fetch_failed':
      case 'package_dpkg_failed':
      case 'service_start_guard_failed':
      case 'service_start_guard_cleanup_failed':
        return text.packageInstallationFailed;
      case 'installed_binary_not_found':
      case 'binary_verification_failed':
      case 'binary_version_unavailable':
      case 'service_verification_failed':
        return text.installationVerificationFailed;
      default:
        return code ? text.installationFailed : null;
    }
  })();

  const controls = !isDisconnected && status && status.installed && controlsSupported ? (
    <div className="form-actions">
      {configQuery.data?.currentConfigVersionId && (status.state === 'stopped' || status.state === 'installed' || status.state === 'failed') && operations.has('start') && (
        <button className="primary-button" type="button" disabled={busy} onClick={() => runOperation('start')}>
          {busy ? text.operationPending : text.startAction}
        </button>
      )}
      {status.state === 'running' && operations.has('stop') && (
        <button className="secondary-button" type="button" disabled={busy} onClick={() => runOperation('stop')}>
          {text.stopAction}
        </button>
      )}
      {(status.state === 'running' || status.state === 'failed' || status.state === 'degraded') && operations.has('restart') && (
        <button className="secondary-button" type="button" disabled={busy} onClick={() => runOperation('restart')}>
          {text.restartAction}
        </button>
      )}
    </div>
  ) : null;

  const installationControl = !isDisconnected && status?.state === 'not_installed' && installationSupported ? (
    <div className="form-actions">
      <button className="primary-button" type="button" disabled={busy} onClick={runInstallation}>
        {installationBusy ? text.installationPending : text.installAction}
      </button>
    </div>
  ) : null;

  const panel = (
    <section className="vpn-core-management-section" style={{ gridColumn: '1 / -1' }}>
      <div className="panel vpn-core-status-panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">{text.title}</div>
            <p className="panel-subtitle">{text.subtitle}</p>
          </div>
          <span className={`badge badge-${tone.replace(/[^a-z0-9-]/g, '-')}`}>{badgeLabel}</span>
        </div>

        <div className="empty-state empty-state-card">
          {!isDisconnected && <strong>{title}</strong>}
          <span>{description}</span>
          {activeOperation && <span className="muted-text">{text.operationQueued}</span>}
          {installationJobId && installationJob?.status !== 'succeeded' && (
            <span className="muted-text">{text.installationQueued}</span>
          )}
          {installationJobId && installationJob?.status === 'succeeded' && !status?.installed && (
            <span className="muted-text">{text.installationAwaitingHeartbeat}</span>
          )}
          {(operationMutation.isError || operationFailure) && (
            <span className="form-message form-message-error">
              {operationFailure ?? errorMessage(operationMutation.error, text.operationFailed)}
            </span>
          )}
          {installationError && (
            <span className="form-message form-message-error">{installationError}</span>
          )}
          {installationControl}
          {!isDisconnected && status?.installed && (
            <Link className="text-link" to={`/protocol-settings/${encodeURIComponent(serverId ?? '')}`}>{text.configureProtocol} →</Link>
          )}
          {controls}
          {!isDisconnected && status?.state === 'not_installed' && !installationSupported && (
            <span className="muted-text">{text.installationUnsupported}</span>
          )}
          {!isDisconnected && status?.installed && !controlsSupported && (
            <span className="muted-text">{text.unsupportedControls}</span>
          )}
          {canRetry && !busy && (
            <button className="secondary-button" type="button" disabled={serverQuery.isFetching} onClick={() => void serverQuery.refetch()}>
              {serverQuery.isFetching ? text.checkingAction : text.retryAction}
            </button>
          )}
        </div>

        {status && (
          <details className="server-connection-technical-details">
            <summary>{text.technicalDetails}</summary>
            <div className="detail-list">
              <div className="detail-row"><span>{text.version}</span><strong>{valueOrFallback(status.version, text.notAvailable)}</strong></div>
              <div className="detail-row"><span>{text.service}</span><strong>{valueOrFallback(status.serviceName, text.notAvailable)}</strong></div>
              <div className="detail-row"><span>{text.serviceState}</span><strong>{valueOrFallback(status.serviceState, text.notAvailable)}</strong></div>
              <div className="detail-row"><span>{text.binaryPath}</span><strong>{valueOrFallback(status.binaryPath, text.notAvailable)}</strong></div>
              <div className="detail-row"><span>{text.checkedAt}</span><strong>{formatDate(status.checkedAt, text.notAvailable)}</strong></div>
            </div>
          </details>
        )}
      </div>
    </section>
  );

  const guidancePanel = guidance && agent ? (
    <div
      className="form-message form-message-warning server-inventory-next-action"
      style={{ display: 'grid', gap: 8, marginTop: 14, textAlign: 'left' }}
    >
      <strong>{guidance.title}</strong>
      <span>{guidance.description}</span>
      <div className="form-actions">
        <button
          className="small-button"
          type="button"
          disabled={serverQuery.isFetching}
          onClick={() => void serverQuery.refetch()}
        >
          {serverQuery.isFetching ? text.checkingAction : guidance.action}
        </button>
      </div>
    </div>
  ) : null;

  return <LegacyServerDetailsPage vpnPanel={hostsVPNPlane ? panel : null} connectionGuidance={guidancePanel} />;
}
