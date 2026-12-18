import { WorkspaceNav } from '../../shared/ui/WorkspaceNav';
import { StatusBadge } from '../../shared/ui/StatusBadge';
import { parseVPNCoreStatus } from '../../entities/server/model/vpnCoreStatus';
import './serverWorkspace.css';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { ApiError, getManagerBaseUrl } from '../../shared/api/client';
import {
  applyConfigVersion,
  assignServerRoutingProfile,
  clearServerRoutingProfile,
  createServerRegistrationToken,
  deleteConfigVersion,
  deleteServer,
  getConfigVersions,
  getServer,
  getServerRoutingProfile,
  pinConfigVersion,
  reapplyConfigVersion,
  renderConfig,
  unpinConfigVersion,
  updateServer,
  validateConfigVersion,
  type ConfigApplyJob,
  type ConfigVersion,
  type RegistrationTokenResponse,
  type ValidationResult,
} from '../../entities/server/api/serverApi';
import {
  clearCompletedConfigApplyJobs,
  getConfigApplyJobsPage,
} from '../../entities/server/api/deploymentHistoryApi';
import { getRoutingProfiles } from '../../entities/routingProfile/api/routingProfileApi';
import { t, translateStatus } from '../../shared/i18n/i18n';
import './DeploymentHistoryControls.css';

const APPLY_HISTORY_PAGE_SIZE = 8;

function formatDate(value?: string | null): string {
  if (!value) {
    return t('common.notAvailable');
  }

  const date = new Date(value);

  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function formatValue(value?: string | null): string {
  return value && value.trim() !== '' ? value : '—';
}

function deploymentRoleLabel(role: string): string {
  switch (role) {
    case 'management':
      return t('servers.deploymentRole.management');
    case 'vpn':
      return t('servers.deploymentRole.vpn');
    case 'hybrid':
      return t('servers.deploymentRole.hybrid');
    default:
      return formatValue(role);
  }
}

function formatCapabilities(capabilities?: Record<string, unknown> | null): string {
  if (!capabilities || Object.keys(capabilities).length === 0) {
    return '—';
  }

  return JSON.stringify(capabilities, null, 2);
}

function isValidIpAddress(value: string): boolean {
  const candidate = value.trim();
  const ipv4Parts = candidate.split('.');

  if (
    ipv4Parts.length === 4
    && ipv4Parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
  ) {
    return true;
  }

  if (!candidate.includes(':')) {
    return false;
  }

  try {
    const parsed = new URL(`http://[${candidate}]/`);
    return parsed.hostname.length > 2;
  } catch {
    return false;
  }
}

function getUpdateErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === 'name_required') {
      return t('serverDetails.editValidationNameRequired');
    }
    if (error.code === 'invalid_client_hostname') {
      return t('serverDetails.invalidClientHostname');
    }
    if (error.status === 400) {
      return t('serverDetails.editValidationPublicIpInvalid');
    }
    if (error.status === 403) {
      return t('serverDetails.editPermissionError');
    }
  }

  return t('serverDetails.editError');
}

function getDeleteErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === 'server_in_use' || error.status === 409) {
      return t('serverDetails.deleteInUseError');
    }
    if (error.status === 403) {
      return t('serverDetails.deletePermissionError');
    }
  }

  return t('serverDetails.deleteError');
}

function ConnectionStatusBadge({ status }: { status?: string | null }) {
  const normalizedStatus = status?.trim().toLowerCase() || 'unknown';
  const label = normalizedStatus === 'online'
    ? t('serverDetails.connectionOnline')
    : normalizedStatus === 'offline'
      ? t('serverDetails.connectionOffline')
      : normalizedStatus === 'awaiting_agent'
        ? t('serverDetails.connectionAwaitingAgent')
        : normalizedStatus === 'not_applicable'
          ? t('serverDetails.connectionNotApplicable')
          : translateStatus(normalizedStatus);
  return <StatusBadge status={normalizedStatus} label={label} />;
}

function DetailRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="detail-row">
      <span>{label}</span>
      <strong>{children}</strong>
    </div>
  );
}

function RegistrationTokenResult({
  registrationToken,
  configSnippet,
  onCopy,
  isCopied = false,
  isConfigCollapsible = false,
}: {
  registrationToken: RegistrationTokenResponse;
  configSnippet: string;
  onCopy?: () => void;
  isCopied?: boolean;
  isConfigCollapsible?: boolean;
}) {
  const [isConfigExpanded, setIsConfigExpanded] = useState(false);

  return (
    <div className="token-result">
      <div className="form-message form-message-warning" role="status">
        {t('serverDetails.registrationTokenWarning')}
      </div>
      <div className="registration-token-display">
        <span>{t('serverDetails.registrationToken')}</span>
        <div className="registration-token-field">
          <code>{registrationToken.registrationToken}</code>
          {onCopy && (
            <button
              className="small-button registration-token-copy-button"
              type="button"
              onClick={onCopy}
            >
              {t('serverDetails.copyRegistrationToken')}
            </button>
          )}
        </div>
        {isCopied && (
          <span className="registration-token-copy-feedback" role="status">
            {t('serverDetails.registrationTokenCopied')}
          </span>
        )}
      </div>
      <DetailRow label={t('vpnAccounts.expiresAt')}>{formatDate(registrationToken.expiresAt)}</DetailRow>
      <div className="registration-token-config-example">
        {isConfigCollapsible ? (
          <button
            className="small-button registration-token-config-toggle"
            type="button"
            aria-expanded={isConfigExpanded}
            onClick={() => setIsConfigExpanded((current) => !current)}
          >
            {isConfigExpanded
              ? t('serverDetails.hideAgentConfigExample')
              : t('serverDetails.showAgentConfigExample')}
          </button>
        ) : (
          <div className="panel-title token-snippet-title">{t('serverDetails.exampleAgentConfig')}</div>
        )}
        {(!isConfigCollapsible || isConfigExpanded) && (
          <pre className="code-block">{configSnippet}</pre>
        )}
      </div>
    </div>
  );
}

function formatStageValue(value: unknown): string {
  if (typeof value === 'string' && value.trim() !== '') {
    return value;
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    return String(value);
  }
  if (value && typeof value === 'object') {
    return 'reported';
  }
  return '—';
}

function StageSummary({ resultPayload }: { resultPayload?: Record<string, unknown> | null }) {
  const stages = ['stage', 'validate', 'apply', 'restart', 'healthcheck', 'rollback'];

  return (
    <div className="stage-summary">
      {stages.map((stage) => (
        <span className="stage-pill" key={stage}>
          <span>{stage}</span>
          <strong>{formatStageValue(resultPayload?.[stage])}</strong>
        </span>
      ))}
    </div>
  );
}

const serverSections = ['overview', 'connection', 'services', 'routing', 'deployments', 'settings'] as const;

export function ServerDetailsPage({ vpnPanel, connectionGuidance }: { vpnPanel?: ReactNode; connectionGuidance?: ReactNode }) {
  const { serverId, section } = useParams<{ serverId: string; section: string }>();
  const routeLocation = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const activeSection = serverSections.includes(section as typeof serverSections[number]) ? section : 'overview';
  const sectionPath = (value: string) => `/servers/${encodeURIComponent(serverId ?? '')}/${value}${routeLocation.search}`;
  useEffect(() => {
    if (section !== activeSection) {
      navigate(sectionPath(activeSection ?? 'overview'), { replace: true, state: routeLocation.state });
    }
  }, [serverId, section, activeSection, routeLocation.search, navigate]);

  const wasJustCreated = Boolean(
    (routeLocation.state as { serverCreated?: boolean } | null)?.serverCreated,
  );
  const [registrationToken, setRegistrationToken] = useState<RegistrationTokenResponse | null>(null);
  const [isRegistrationTokenDialogOpen, setIsRegistrationTokenDialogOpen] = useState(false);
  const [isRegistrationTokenCopied, setIsRegistrationTokenCopied] = useState(false);
  const [isSetupCommandCopied, setIsSetupCommandCopied] = useState(false);
  const [statusCheckError, setStatusCheckError] = useState(false);
  const registrationSuccessHandled = useRef(false);
  const [selectedRoutingProfileId, setSelectedRoutingProfileId] = useState('');
  const [isDeleteOpen, setIsDeleteOpen] = useState(false);
  const [deleteConfirmation, setDeleteConfirmation] = useState('');
  const [isEditing, setIsEditing] = useState(false);
  const [hasSubmittedEdit, setHasSubmittedEdit] = useState(false);
  const [updateSucceeded, setUpdateSucceeded] = useState(false);
  const [editName, setEditName] = useState('');
  const [editProvider, setEditProvider] = useState('');
  const [editLocation, setEditLocation] = useState('');
  const [editPublicIp, setEditPublicIp] = useState('');
  const [editClientHostname, setEditClientHostname] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [applyHistoryPage, setApplyHistoryPage] = useState(0);
  const [selectedVersionId, setSelectedVersionId] = useState<string | null>(null);
  const [validationResults, setValidationResults] = useState<Record<string, ValidationResult>>({});
  const completedJobsSnapshot = useRef('');

  const serverQuery = useQuery({
    queryKey: ['server', serverId],
    queryFn: () => getServer(serverId ?? ''),
    enabled: Boolean(serverId),
    refetchInterval: (query) => (
      isRegistrationTokenDialogOpen
      && Boolean(registrationToken)
      && !query.state.data?.agent
        ? 5000
        : false
    ),
  });

  const routingProfilesQuery = useQuery({
    queryKey: ['routing-profiles'],
    queryFn: getRoutingProfiles,
  });

  const serverRoutingProfileQuery = useQuery({
    queryKey: ['server-routing-profile', serverId],
    queryFn: () => getServerRoutingProfile(serverId ?? ''),
    enabled: Boolean(serverId),
  });

  useEffect(() => {
    setSelectedRoutingProfileId(serverRoutingProfileQuery.data?.routingProfile?.id ?? '');
  }, [serverRoutingProfileQuery.data?.routingProfile?.id]);

  const registrationTokenMutation = useMutation({
    mutationFn: () => createServerRegistrationToken(serverId ?? ''),
    onMutate: () => {
      setIsRegistrationTokenCopied(false);
      setIsSetupCommandCopied(false);
      setStatusCheckError(false);
      registrationSuccessHandled.current = false;
    },
    onSuccess: (response) => {
      setRegistrationToken(response);
      setIsRegistrationTokenDialogOpen(true);
    },
  });

  const openRegistrationOnboarding = () => {
    const expiresAt = registrationToken ? new Date(registrationToken.expiresAt).getTime() : 0;
    const canReuseCurrentToken = Boolean(
      registrationToken
      && Number.isFinite(expiresAt)
      && expiresAt > Date.now(),
    );

    if (canReuseCurrentToken) {
      setIsRegistrationTokenDialogOpen(true);
      return;
    }

    registrationTokenMutation.mutate();
  };

  const copyRegistrationToken = async () => {
    if (!registrationToken || !navigator.clipboard) {
      return;
    }

    await navigator.clipboard.writeText(registrationToken.registrationToken);
    setIsRegistrationTokenCopied(true);
    window.setTimeout(() => setIsRegistrationTokenCopied(false), 1800);
  };

  const copySetupCommand = async (setupCommand: string) => {
    if (!navigator.clipboard) {
      return;
    }

    await navigator.clipboard.writeText(setupCommand);
    setIsSetupCommandCopied(true);
    window.setTimeout(() => setIsSetupCommandCopied(false), 1800);
  };

  const checkAgentStatus = async () => {
    setStatusCheckError(false);
    const result = await serverQuery.refetch();
    if (result.isError) {
      setStatusCheckError(true);
    }
  };

  useEffect(() => {
    if (
      isRegistrationTokenDialogOpen
      && registrationToken
      && serverQuery.isError
      && serverQuery.data
    ) {
      setStatusCheckError(true);
    }
    if (
      isRegistrationTokenDialogOpen
      && registrationToken
      && serverQuery.data
      && !serverQuery.isError
    ) {
      setStatusCheckError(false);
    }
  }, [
    isRegistrationTokenDialogOpen,
    registrationToken,
    serverQuery.data,
    serverQuery.dataUpdatedAt,
    serverQuery.isError,
  ]);

  useEffect(() => {
    if (
      !isRegistrationTokenDialogOpen
      || !registrationToken
      || !serverQuery.data?.agent
      || registrationSuccessHandled.current
    ) {
      return;
    }

    registrationSuccessHandled.current = true;
    setStatusCheckError(false);
    void Promise.all([
      queryClient.invalidateQueries({ queryKey: ['server', serverId] }),
      queryClient.invalidateQueries({ queryKey: ['servers'] }),
    ]);
  }, [
    isRegistrationTokenDialogOpen,
    queryClient,
    registrationToken,
    serverId,
    serverQuery.data?.agent,
  ]);

  useEffect(() => {
    if (!isRegistrationTokenDialogOpen) {
      return undefined;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsRegistrationTokenDialogOpen(false);
      }
    };

    document.addEventListener('keydown', handleKeyDown);
    document.body.style.overflow = 'hidden';

    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.body.style.overflow = '';
    };
  }, [isRegistrationTokenDialogOpen]);

  const configVersionsQuery = useQuery({
    queryKey: ['server-config-versions', serverId],
    queryFn: () => getConfigVersions(serverId ?? ''),
    enabled: Boolean(serverId),
  });

  const applyJobsQuery = useQuery({
    queryKey: ['server-config-apply-jobs', serverId, applyHistoryPage],
    queryFn: () => getConfigApplyJobsPage(
      serverId ?? '',
      APPLY_HISTORY_PAGE_SIZE,
      applyHistoryPage * APPLY_HISTORY_PAGE_SIZE,
    ),
    enabled: Boolean(serverId),
    refetchInterval: (query) => activeSection === 'deployments' && applyHistoryPage === 0
      && query.state.data?.items.some(job => job.status === 'pending' || job.status === 'in_progress')
        ? 2000 : false,
  });

  useEffect(() => {
    const snapshot = `${serverId}:` + (applyJobsQuery.data?.items ?? [])
      .filter(job => job.status === 'succeeded' || job.status === 'failed')
      .map(job => `${job.id}:${job.status}:${job.updatedAt}`).join(',');
    if (snapshot === completedJobsSnapshot.current) return;
    completedJobsSnapshot.current = snapshot;
    // A queued apply is asynchronous: fetch the authoritative current version
    // again when Agent completes it, including a failed apply or rollback.
    void queryClient.invalidateQueries({ queryKey: ['server-config-versions', serverId] });
  }, [applyJobsQuery.data, serverId, queryClient]);

  useEffect(() => {
    setApplyHistoryPage(0);
  }, [serverId]);

  useEffect(() => {
    const total = applyJobsQuery.data?.total;
    if (total === undefined || applyHistoryPage === 0) {
      return;
    }
    const lastPage = Math.max(0, Math.ceil(total / APPLY_HISTORY_PAGE_SIZE) - 1);
    if (applyHistoryPage > lastPage) {
      setApplyHistoryPage(lastPage);
    }
  }, [applyHistoryPage, applyJobsQuery.data?.total]);

  const refreshConfigQueries = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['server-config-versions', serverId] }),
      queryClient.invalidateQueries({ queryKey: ['server-config-apply-jobs', serverId] }),
    ]);
  };

  const refreshRoutingProfileAssignment = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['server-routing-profile', serverId] }),
      queryClient.invalidateQueries({ queryKey: ['server-config-versions', serverId] }),
    ]);
  };

  const assignRoutingProfileMutation = useMutation({
    mutationFn: () => assignServerRoutingProfile(serverId ?? '', { routingProfileId: selectedRoutingProfileId }),
    onSuccess: refreshRoutingProfileAssignment,
  });

  const clearRoutingProfileMutation = useMutation({
    mutationFn: () => clearServerRoutingProfile(serverId ?? ''),
    onSuccess: async () => {
      setSelectedRoutingProfileId('');
      await refreshRoutingProfileAssignment();
    },
  });

  const renderConfigMutation = useMutation({
    mutationFn: () => renderConfig(serverId ?? ''),
    onSuccess: async (response) => {
      validateConfigMutation.reset();
      applyConfigMutation.reset();
      reapplyConfigMutation.reset();
      setSelectedVersionId(response.configVersion.id);
      setValidationResults(current => ({ ...current, [response.configVersion.id]: response.validationResult }));
      await refreshConfigQueries();
    },
  });

  const validateConfigMutation = useMutation({
    mutationFn: (versionId: string) => validateConfigVersion(serverId ?? '', versionId),
    onSuccess: async response => {
      setValidationResults(current => ({ ...current, [response.configVersion.id]: response.validationResult }));
      await refreshConfigQueries();
    },
  });

  const applyConfigMutation = useMutation({
    mutationFn: (versionId: string) => applyConfigVersion(serverId ?? '', versionId),
    onSuccess: async () => {
      setApplyHistoryPage(0);
      await refreshConfigQueries();
    },
  });

  const reapplyConfigMutation = useMutation({
    mutationFn: (versionId: string) => reapplyConfigVersion(serverId ?? '', versionId),
    onSuccess: async () => {
      setApplyHistoryPage(0);
      await refreshConfigQueries();
    },
  });

  const deleteConfigVersionMutation = useMutation({
    mutationFn: (versionId: string) => deleteConfigVersion(serverId ?? '', versionId),
    onSuccess: refreshConfigQueries,
  });

  const pinConfigVersionMutation = useMutation({
    mutationFn: (versionId: string) => pinConfigVersion(serverId ?? '', versionId),
    onSuccess: refreshConfigQueries,
  });

  const unpinConfigVersionMutation = useMutation({
    mutationFn: (versionId: string) => unpinConfigVersion(serverId ?? '', versionId),
    onSuccess: refreshConfigQueries,
  });

  const clearApplyHistoryMutation = useMutation({
    mutationFn: () => clearCompletedConfigApplyJobs(serverId ?? ''),
    onSuccess: async () => {
      setApplyHistoryPage(0);
      await refreshConfigQueries();
    },
  });

  const updateServerMutation = useMutation({
    mutationFn: () => {
      const currentServer = serverQuery.data;
      if (!currentServer) {
        throw new Error('Server data is unavailable.');
      }

      const nextName = editName.trim();
      const nextProvider = editProvider.trim();
      const nextLocation = editLocation.trim();
      const nextPublicIp = editPublicIp.trim();
      const nextClientHostname = editClientHostname.trim();
      const nextDescription = editDescription.trim();

      return updateServer(serverId ?? '', {
        ...(nextName !== currentServer.name ? { name: nextName } : {}),
        ...(nextProvider !== (currentServer.provider ?? '') ? { provider: nextProvider } : {}),
        ...(nextLocation !== (currentServer.location ?? '') ? { location: nextLocation } : {}),
        ...(nextPublicIp !== (currentServer.publicIp ?? '') ? { publicIp: nextPublicIp } : {}),
        ...(nextClientHostname !== (currentServer.clientHostname ?? '') ? { clientHostname: nextClientHostname } : {}),
        ...(nextDescription !== (currentServer.description ?? '')
          ? { description: nextDescription }
          : {}),
      });
    },
    onSuccess: async () => {
      setIsEditing(false);
      setHasSubmittedEdit(false);
      setUpdateSucceeded(true);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['server', serverId] }),
        queryClient.invalidateQueries({ queryKey: ['servers'] }),
      ]);
    },
  });

  const deleteServerMutation = useMutation({
    mutationFn: () => deleteServer(serverId ?? ''),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['servers'] });
      navigate('/servers', { replace: true, state: { serverDeleted: true } });
    },
  });

  if (!serverId) {
    return (
      <section className="page">
        <h1>{t('serverDetails.notFoundTitle')}</h1>
        <p className="muted-text">{t('serverDetails.noServerId')}</p>
        <Link className="text-link" to="/servers">{t('serverDetails.backToServers')}</Link>
      </section>
    );
  }

  const isNotFound =
    serverQuery.error instanceof ApiError && serverQuery.error.status === 404;

  if (serverQuery.isLoading) {
    return (
      <section className="page">
        <p className="muted-text">{t('serverDetails.loading')}</p>
      </section>
    );
  }

  if (serverQuery.isError) {
    return (
      <section className="page">
        <h1>{isNotFound ? t('serverDetails.notFoundTitle') : t('serverDetails.unavailableTitle')}</h1>
        <p className="muted-text">
          {isNotFound
            ? t('serverDetails.requestedNotFound')
            : t('serverDetails.loadError')}
        </p>
        <Link className="text-link" to="/servers">{t('serverDetails.backToServers')}</Link>
      </section>
    );
  }

  const server = serverQuery.data;

  if (!server) {
    return (
      <section className="page">
        <h1>{t('serverDetails.unavailableTitle')}</h1>
        <p className="muted-text">{t('serverDetails.loadError')}</p>
        <Link className="text-link" to="/servers">{t('serverDetails.backToServers')}</Link>
      </section>
    );
  }

  const agent = server.agent;
  const editNameIsValid = editName.trim() !== '';
  const editPublicIpIsValid = isValidIpAddress(editPublicIp);
  const publicIpChanged = editPublicIp.trim() !== (server.publicIp ?? '');
  const clientHostnameChanged = editClientHostname.trim() !== (server.clientHostname ?? '');
  const currentClientEndpoint = server.clientHostname || server.publicIp || server.hostname || '—';
  const nextClientEndpoint = editClientHostname.trim() || editPublicIp.trim() || server.hostname || '—';
  const hasServerChanges =
    editName.trim() !== server.name
    || editProvider.trim() !== (server.provider ?? '')
    || editLocation.trim() !== (server.location ?? '')
    || publicIpChanged
    || clientHostnameChanged
    || editDescription.trim() !== (server.description ?? '');
  const canSaveServer =
    hasServerChanges
    && editNameIsValid
    && editPublicIpIsValid
    && !updateServerMutation.isPending;
  const canDeleteServer = deleteConfirmation === server.name && !deleteServerMutation.isPending;
  const routingProfiles = routingProfilesQuery.data?.items ?? [];
  const assignedRoutingProfile = serverRoutingProfileQuery.data?.routingProfile ?? null;
  const canSaveRoutingProfile = selectedRoutingProfileId.trim() !== '';
  const configVersions = configVersionsQuery.data?.items ?? [];
  const applyJobs = applyJobsQuery.data?.items ?? [];
  const applyJobsTotal = applyJobsQuery.data?.total ?? 0;
  const applyHistoryPageCount = Math.max(1, Math.ceil(applyJobsTotal / APPLY_HISTORY_PAGE_SIZE));
  const applyHistoryFrom = applyJobsTotal === 0 ? 0 : (applyJobsQuery.data?.offset ?? 0) + 1;
  const applyHistoryTo = applyJobsTotal === 0
    ? 0
    : Math.min((applyJobsQuery.data?.offset ?? 0) + applyJobs.length, applyJobsTotal);
  const versionsById = new Map(configVersions.map((version) => [version.id, version]));
  const currentConfigVersionId = configVersionsQuery.data?.currentConfigVersionId ?? null;
  const currentVersion = configVersions.find(version => version.id === currentConfigVersionId);
  const selectedVersion = configVersions.find(version => version.id === selectedVersionId)
    ?? currentVersion ?? configVersions[0];
  const selectedJob = applyJobs.find(job => job.configVersionId === selectedVersion?.id);
  const selectedValidation = selectedVersion ? validationResults[selectedVersion.id] : undefined;
  const configError = renderConfigMutation.error ?? validateConfigMutation.error
    ?? applyConfigMutation.error ?? reapplyConfigMutation.error;
  const configActionPending = validateConfigMutation.isPending || applyConfigMutation.isPending
    || reapplyConfigMutation.isPending || deleteConfigVersionMutation.isPending
    || pinConfigVersionMutation.isPending || unpinConfigVersionMutation.isPending
    || applyJobs.some(job => job.status === 'pending' || job.status === 'in_progress');
  const managerBaseUrl = registrationToken?.managerUrl || getManagerBaseUrl();
  const configSnippet = registrationToken
    ? `manager_url: ${JSON.stringify(managerBaseUrl)}\nregistration_token: ${JSON.stringify(registrationToken.registrationToken)}\nheartbeat_interval_seconds: 30`
    : '';
  const setupCommand = registrationToken?.bootstrapCommand?.trim() ?? '';

  return (
    <section className="page server-details-page">
      <Link className="text-link" to="/servers">{t('serverDetails.backToServersArrow')}</Link>

      {wasJustCreated && (
        <div className="form-message form-message-success" role="status">
          {t('servers.createSuccess')}
        </div>
      )}

      {updateSucceeded && (
        <div className="form-message form-message-success" role="status">
          {t('serverDetails.editSuccess')}
        </div>
      )}

      <div className="page-header server-details-header">
        <div>
          <h1>{formatValue(server.name)}</h1>
          <p>{formatValue(server.description)}</p>
        </div>

        <div className="server-workspace-context">
          <span>{deploymentRoleLabel(server.deploymentRole)}</span>
          <StatusBadge status={server.status} />
          <ConnectionStatusBadge status={server.inventory.connectionState} />
        </div>
      </div>
      <WorkspaceNav label={t('serverWorkspace.navigation')} items={serverSections.map(value => ({ href: sectionPath(value), label: t(`serverWorkspace.${value}`) }))} />
      <div className="server-workspace-content" data-route-scroll-target tabIndex={-1}>
      {activeSection === 'overview' && (
        <section className="panel server-workspace-overview">
          <h2>{t('serverWorkspace.overview')}</h2>
          <div className="server-workspace-summaries">
            <Link to={sectionPath('connection')}><strong>{t('serverWorkspace.connection')}</strong><ConnectionStatusBadge status={server.inventory.connectionState} /><span>{t('serverDetails.lastContact')}: {formatDate(agent?.lastSeenAt)}</span></Link>
            {server.deploymentRole !== 'management' && <Link to={sectionPath('services')}><strong>{t('serverWorkspace.services')}</strong><StatusBadge status={server.inventory.connectionState === 'online' ? (parseVPNCoreStatus(agent?.capabilities)?.state ?? 'unknown') : 'unknown'} /></Link>}
            <Link to={sectionPath('deployments')}><strong>{t('serverWorkspace.deployments')}</strong><span>{t('serverWorkspace.currentConfiguration')}: {configVersionsQuery.isSuccess ? (currentVersion ? `v${currentVersion.version}` : currentConfigVersionId ? t('common.notAvailable') : t('serverWorkspace.notApplied')) : t(configVersionsQuery.isPending ? 'common.loading' : 'common.notAvailable')}</span><span>{t('serverWorkspace.reviewDeployments')}</span></Link>
          </div>
          <p>{t(server.inventory.connectionState === 'awaiting_agent' ? 'serverWorkspace.connectNext' : server.inventory.connectionState === 'offline' ? 'serverWorkspace.restoreNext' : 'serverWorkspace.reviewNext')}</p>
          <Link className="primary-button" to={sectionPath(server.inventory.connectionState === 'awaiting_agent' || server.inventory.connectionState === 'offline' ? 'connection' : 'deployments')}>{t('serverWorkspace.nextAction')}</Link>
        </section>
      )}
      <div className="server-workspace-domain" hidden={activeSection !== 'settings'}>
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title">{t('serverDetails.detailsTitle')}</div>
            {!isEditing && (
              <button
                className="small-button"
                type="button"
                onClick={() => {
                  setEditName(server.name);
                  setEditProvider(server.provider ?? '');
                  setEditLocation(server.location ?? '');
                  setEditPublicIp(server.publicIp ?? '');
                  setEditClientHostname(server.clientHostname ?? '');
                  setEditDescription(server.description ?? '');
                  setHasSubmittedEdit(false);
                  setUpdateSucceeded(false);
                  updateServerMutation.reset();
                  setIsEditing(true);
                }}
              >
                {t('serverDetails.editServer')}
              </button>
            )}
          </div>

          {isEditing ? (
            <form
              className="server-edit-form"
              noValidate
              onSubmit={(event) => {
                event.preventDefault();
                setHasSubmittedEdit(true);
                if (canSaveServer) {
                  updateServerMutation.mutate();
                }
              }}
            >
              <div className="server-edit-grid">
                <label className="field">
                  <span>{t('servers.name')}</span>
                  <input
                    autoFocus
                    required
                    value={editName}
                    onChange={(event) => setEditName(event.target.value)}
                    aria-invalid={hasSubmittedEdit && !editNameIsValid}
                  />
                  {hasSubmittedEdit && !editNameIsValid && (
                    <small className="field-error">
                      {t('serverDetails.editValidationNameRequired')}
                    </small>
                  )}
                </label>

                <label className="field">
                  <span>{t('servers.publicIp')}</span>
                  <input
                    required
                    value={editPublicIp}
                    onChange={(event) => setEditPublicIp(event.target.value)}
                    aria-invalid={hasSubmittedEdit && !editPublicIpIsValid}
                  />
                  {hasSubmittedEdit && !editPublicIpIsValid && (
                    <small className="field-error">
                      {t('serverDetails.editValidationPublicIpInvalid')}
                    </small>
                  )}
                </label>

                {server.deploymentRole !== 'management' && (
                  <label className="field">
                    <span>{t('serverDetails.clientHostname')}</span>
                    <input
                      value={editClientHostname}
                      onChange={(event) => setEditClientHostname(event.target.value)}
                      placeholder="vpn.example.com"
                      maxLength={254}
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                    <small>{t('serverDetails.clientHostnameHint')}</small>
                  </label>
                )}

                <label className="field">
                  <span>{t('servers.provider')}</span>
                  <input
                    value={editProvider}
                    onChange={(event) => setEditProvider(event.target.value)}
                  />
                </label>

                <label className="field">
                  <span>{t('servers.location')}</span>
                  <input
                    value={editLocation}
                    onChange={(event) => setEditLocation(event.target.value)}
                  />
                </label>

                <label className="field server-edit-description">
                  <span>{t('servers.description')}</span>
                  <input
                    value={editDescription}
                    onChange={(event) => setEditDescription(event.target.value)}
                  />
                </label>
              </div>

              {(publicIpChanged || clientHostnameChanged) && (
                <div className="form-message form-message-warning form-content-flow" role="status">
                  {server.deploymentRole !== 'management' && (
                    <>
                      <p>{t('serverDetails.clientEndpointChange', { before: currentClientEndpoint, after: nextClientEndpoint })}</p>
                      <p>{t(currentClientEndpoint === nextClientEndpoint ? 'serverDetails.clientEndpointDnsHint' : 'serverDetails.clientEndpointChangeHint')}</p>
                    </>
                  )}
                  {publicIpChanged && <p>{t('serverDetails.editPublicIpWarning')}</p>}
                </div>
              )}

              {updateServerMutation.isError && (
                <div className="form-message form-message-error" role="alert">
                  {getUpdateErrorMessage(updateServerMutation.error)}
                </div>
              )}

              <div className="form-actions">
                <button
                  className="primary-button"
                  type="submit"
                  disabled={updateServerMutation.isPending || !hasServerChanges}
                >
                  {updateServerMutation.isPending
                    ? t('serverDetails.editSaving')
                    : t('serverDetails.editSave')}
                </button>
                <button
                  className="small-button"
                  type="button"
                  disabled={updateServerMutation.isPending}
                  onClick={() => {
                    setIsEditing(false);
                    setHasSubmittedEdit(false);
                    updateServerMutation.reset();
                  }}
                >
                  {t('common.cancel')}
                </button>
              </div>
            </form>
          ) : (
            <div className="detail-list">
              <DetailRow label={t('serverDetails.labelName')}>{formatValue(server.name)}</DetailRow>
              <DetailRow label={t('serverDetails.labelDeploymentRole')}>{deploymentRoleLabel(server.deploymentRole)}</DetailRow>
              <DetailRow label={t('serverDetails.labelDescription')}>{formatValue(server.description)}</DetailRow>
              <DetailRow label={t('serverDetails.labelProvider')}>{formatValue(server.provider)}</DetailRow>
              <DetailRow label={t('serverDetails.labelLocation')}>{formatValue(server.location)}</DetailRow>
              <DetailRow label={t('serverDetails.labelPublicIp')}>{formatValue(server.publicIp)}</DetailRow>
              {server.deploymentRole !== 'management' && (
                <DetailRow label={t('serverDetails.clientHostname')}>{formatValue(server.clientHostname)}</DetailRow>
              )}
              <DetailRow label={t('serverDetails.labelPrivateIp')}>{formatValue(server.privateIp)}</DetailRow>
              <DetailRow label={t('serverDetails.labelServerStatus')}><StatusBadge status={server.status} /></DetailRow>
              <DetailRow label={t('serverDetails.labelCreatedAt')}>{formatDate(server.createdAt)}</DetailRow>
              <DetailRow label={t('serverDetails.labelUpdatedAt')}>{formatDate(server.updatedAt)}</DetailRow>
            </div>
          )}
        </div>

      </div>
      <div className="server-workspace-domain" hidden={activeSection !== 'connection'}>
        <div className="panel server-connection-panel">
          {connectionGuidance}
          <div className="panel-title">{t('serverDetails.routeGateConnectionTitle')}</div>
          {server.deploymentRole === 'management' ? (
            <div className="empty-state empty-state-card agent-registration-empty-state">
              <strong>{t('serverDetails.managementNodeNoAgent')}</strong>
              <span>{t('serverDetails.managementNodeNoAgentDescription')}</span>
              <ConnectionStatusBadge status={server.inventory.connectionState} />
            </div>
          ) : agent ? (
            <div className="server-connection-state">
              <div className="server-connection-summary">
                <strong>{t('serverDetails.serverConnected')}</strong>
                <ConnectionStatusBadge status={server.inventory.connectionState} />
              </div>
              <div className="detail-list server-connection-primary-details">
                <DetailRow label={t('serverDetails.lastContact')}>{formatDate(agent.lastSeenAt)}</DetailRow>
              </div>
              <p className="server-connection-component">
                {t('serverDetails.managementComponent', { version: formatValue(agent.agentVersion) })}
              </p>
              <details className="server-connection-technical-details">
                <summary>{t('serverDetails.technicalDetails')}</summary>
                <div className="detail-list">
                  <DetailRow label={t('serverDetails.labelHostname')}>{formatValue(agent.hostname)}</DetailRow>
                  <DetailRow label={t('serverDetails.labelAgentId')}>{formatValue(agent.id)}</DetailRow>
                  <DetailRow label={t('serverDetails.labelServerId')}>{formatValue(server.id)}</DetailRow>
                  <DetailRow label={t('serverDetails.labelAgentVersion')}>{formatValue(agent.agentVersion)}</DetailRow>
                  <DetailRow label={t('serverDetails.labelOs')}>{formatValue(agent.os)}</DetailRow>
                  <DetailRow label={t('serverDetails.labelArch')}>{formatValue(agent.arch)}</DetailRow>
                  <DetailRow label={t('serverDetails.labelCapabilities')}>
                    <pre className="inline-code">{formatCapabilities(agent.capabilities)}</pre>
                  </DetailRow>
                  <DetailRow label={t('serverDetails.capabilityStatus')}><StatusBadge status={server.inventory.capabilityStatus} /></DetailRow>
                  <DetailRow label={t('serverDetails.managedAdapters')}>{server.inventory.managedAdapterCount}</DetailRow>
                  <DetailRow label={t('serverDetails.labelLastSeenAt')}>{formatDate(agent.lastSeenAt)}</DetailRow>
                </div>
              </details>
            </div>
          ) : (
            <div className="empty-state empty-state-card agent-registration-empty-state">
              <strong>{t('serverDetails.noAgent')}</strong>
              <span>{t('serverDetails.noAgentDescription')}</span>
              <button
                className="primary-button"
                type="button"
                disabled={registrationTokenMutation.isPending || !serverId}
                onClick={openRegistrationOnboarding}
              >
                {registrationTokenMutation.isPending
                  ? t('serverDetails.generating')
                  : t('serverDetails.createRegistrationToken')}
              </button>
              {registrationTokenMutation.isError && (
                <div className="form-message form-message-error" role="alert">
                  {t('serverDetails.registrationTokenError')}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      <div className="server-workspace-domain" hidden={activeSection !== 'services'}>
        {vpnPanel ?? <div className="panel"><p>{t('serverDetails.managementNodeNoAgentDescription')}</p></div>}
        {server.deploymentRole !== 'management' && <Link className="text-link" to={`/protocol-settings/${encodeURIComponent(server.id)}`}>{t('navigation.protocolSettings')} →</Link>}
      </div>
      <div className="server-workspace-domain" hidden={activeSection !== 'routing'}>
      <div className="panel routing-profile-assignment-panel">
        <div className="panel-header">
          <div>
            <div className="panel-title">{t('serverDetails.routingProfileTitle')}</div>
            <p className="panel-subtitle">{t('serverDetails.routingProfileSubtitle')}</p>
          </div>
          {assignedRoutingProfile ? <StatusBadge status={assignedRoutingProfile.isDefault ? 'default' : 'custom'} /> : <StatusBadge status="unassigned" />}
        </div>

        {serverRoutingProfileQuery.isError && (
          <div className="form-message form-message-error">{t('serverDetails.routingAssignmentLoadError')}</div>
        )}
        {routingProfilesQuery.isError && (
          <div className="form-message form-message-error">{t('serverDetails.routingProfilesLoadError')}</div>
        )}
        {(assignRoutingProfileMutation.isError || clearRoutingProfileMutation.isError) && (
          <div className="form-message form-message-error">{t('serverDetails.routingAssignmentUpdateError')}</div>
        )}

        <div className="routing-profile-assignment-current">
          <DetailRow label={t('serverDetails.currentProfile')}>{assignedRoutingProfile ? formatValue(assignedRoutingProfile.name) : t('serverDetails.noExplicitAssignment')}</DetailRow>
          <DetailRow label={t('serverDetails.labelDescription')}>{formatValue(assignedRoutingProfile?.description)}</DetailRow>
          <DetailRow label={t('serverDetails.assignedAt')}>{formatDate(serverRoutingProfileQuery.data?.createdAt)}</DetailRow>
          <DetailRow label={t('serverDetails.labelUpdatedAt')}>{formatDate(serverRoutingProfileQuery.data?.updatedAt)}</DetailRow>
        </div>

        <form
          className="routing-profile-assignment-form"
          onSubmit={(event) => {
            event.preventDefault();
            assignRoutingProfileMutation.mutate();
          }}
        >
          <label className="field">
            <span>{t('serverDetails.routingProfileTitle')}</span>
            <select
              value={selectedRoutingProfileId}
              onChange={(event) => setSelectedRoutingProfileId(event.target.value)}
            >
              <option value="">{t('serverDetails.selectRoutingProfile')}</option>
              {routingProfiles.map((profile) => (
                <option value={profile.id} key={profile.id}>
                  {profile.name}{profile.isDefault ? ' (default)' : ''}
                </option>
              ))}
            </select>
          </label>

          <div className="routing-profile-assignment-actions">
            <button
              className="small-button"
              type="submit"
              disabled={!canSaveRoutingProfile || assignRoutingProfileMutation.isPending}
            >
              {assignRoutingProfileMutation.isPending ? t('serverDetails.saving') : t('serverDetails.saveAssignment')}
            </button>
            <button
              className="small-button"
              type="button"
              disabled={clearRoutingProfileMutation.isPending || !assignedRoutingProfile}
              onClick={() => clearRoutingProfileMutation.mutate()}
            >
              {clearRoutingProfileMutation.isPending ? t('serverDetails.clearing') : t('serverDetails.clearAssignment')}
            </button>
          </div>
        </form>
      </div>

      </div>
      <div className="server-workspace-domain" hidden={activeSection !== 'deployments'}>
      <div className="panel admin-table-panel form-content-flow">
        <div className="panel-header">
          <div>
            <div className="panel-title">{t('serverDetails.configVersions')}</div>
            <p className="panel-subtitle">{t('serverDetails.configVersionsSubtitle')}</p>
          </div>
          <button
            className="small-button"
            type="button"
            disabled={renderConfigMutation.isPending}
            onClick={() => renderConfigMutation.mutate()}
          >
            {renderConfigMutation.isPending ? t('serverDetails.rendering') : t('serverDetails.renderConfig')}
          </button>
        </div>

        {!configVersionsQuery.isPending && !configVersionsQuery.isError && (
          <p className="form-message" role="status">
            {t(!selectedVersion
              ? 'serverDetails.deploymentNextRender'
              : selectedJob?.status === 'pending' || selectedJob?.status === 'in_progress'
                ? 'serverDetails.deploymentQueued'
              : selectedJob?.status === 'failed'
                ? 'serverDetails.deploymentApplyFailed'
              : selectedVersion.status === 'validated' && !selectedVersion.appliedAt
                ? 'serverDetails.deploymentNextApply'
                : selectedVersion.appliedAt
                  ? 'serverDetails.deploymentNextCheck'
                  : selectedVersion.status === 'validation_failed'
                    ? 'serverDetails.deploymentValidationFailed'
                    : 'serverDetails.deploymentNextValidate')}
          </p>
        )}
        <p className="muted-text">{t('serverDetails.deploymentAccessHint')}</p>
        <div className="form-actions">
          <Link className="text-link" to={`/protocol-settings/${encodeURIComponent(serverId)}`}>{t('navigation.protocolSettings')} →</Link>
          <Link className="text-link" to={`/vpn-accounts?create=1&server=${encodeURIComponent(serverId)}`}>{t('vpnAccounts.createAction')} →</Link>
          <Link className="text-link" to="/vpn-accounts">{t('navigation.vpnAccounts')} →</Link>
        </div>

        <details className="server-deployment-help">
          <summary>{t('serverDetails.versionPolicy')}</summary>
          <p className="muted-text">{t('serverDetails.configVersionsImmutableHint')}</p>
          <p className="muted-text">{t('serverDetails.configRetentionHint')}</p>
        </details>

        {configVersionsQuery.isError && (
          <div className="form-message form-message-error">{t('serverDetails.configVersionsLoadError')}</div>
        )}

        {renderConfigMutation.isError && (
          <div className="form-message form-message-error">{t('serverDetails.renderConfigError')}</div>
        )}

        {(validateConfigMutation.isError || applyConfigMutation.isError || reapplyConfigMutation.isError || deleteConfigVersionMutation.isError || pinConfigVersionMutation.isError || unpinConfigVersionMutation.isError) && (
          <div className="form-message form-message-error">
            {t('serverDetails.configActionError')}
          </div>
        )}
        {configError instanceof ApiError && <div className="form-message form-message-error" role="alert">{configError.message}</div>}

        {configVersionsQuery.isLoading ? (
          <p className="empty-state">{t('serverDetails.loadingConfigVersions')}</p>
        ) : configVersionsQuery.isError && configVersions.length === 0 ? null : configVersions.length === 0 ? (
          <p className="empty-state">{t('serverDetails.noConfigVersions')}</p>
        ) : (
          <div className="server-config-workspace">
            <div className="server-config-list" role="group" aria-label={t('serverDetails.configVersions')}>
              {configVersions.map((version) => (
                <button
                  key={version.id}
                  type="button"
                  className="server-config-choice"
                  aria-pressed={selectedVersion?.id === version.id}
                  onClick={() => setSelectedVersionId(version.id)}
                >
                  <strong>v{version.version}</strong>
                  <StatusBadge status={version.status} />
                  {currentConfigVersionId === version.id && <span className="badge badge-online">{t('serverDetails.currentConfig')}</span>}
                  {version.pinned && <span className="badge">{t('serverDetails.pinnedConfig')}</span>}
                  <span className="server-config-choice-date">{formatDate(version.createdAt)}</span>
                </button>
              ))}
            </div>
            {(selectedVersion ? [selectedVersion] : []).map((version: ConfigVersion) => {
              const isValidating =
                validateConfigMutation.isPending && validateConfigMutation.variables === version.id;
              const isApplying =
                applyConfigMutation.isPending && applyConfigMutation.variables === version.id;
              const isReapplying =
                reapplyConfigMutation.isPending && reapplyConfigMutation.variables === version.id;
              const isDeleting =
                deleteConfigVersionMutation.isPending && deleteConfigVersionMutation.variables === version.id;
              const isPinning =
                pinConfigVersionMutation.isPending && pinConfigVersionMutation.variables === version.id;
              const isUnpinning =
                unpinConfigVersionMutation.isPending && unpinConfigVersionMutation.variables === version.id;
              const isCurrentConfig = currentConfigVersionId === version.id;
              const hasActiveDeployment = applyJobs.some(
                (job) => job.configVersionId === version.id && (job.status === 'pending' || job.status === 'in_progress'),
              );
              const canDeleteConfigVersion = !isCurrentConfig && !version.pinned && !hasActiveDeployment;

              return (
                <section className="server-config-detail form-content-flow" key={version.id} aria-label={t('serverDetails.selectedVersion', { version: version.version })}>
                  <h3>{t('serverDetails.selectedVersion', { version: version.version })}</h3>
                  <div className="timestamp-stack">
                    <StatusBadge status={version.status} />
                    {isCurrentConfig && <span className="badge badge-online">{t('serverDetails.currentConfig')}</span>}
                    {version.pinned && <span className="badge">{t('serverDetails.pinnedConfig')}</span>}
                  </div>
                  <dl className="server-config-metadata">
                    <div><dt>{t('serverDetails.hash')}</dt><dd><code>{version.configHash}</code></dd></div>
                    <div><dt>{t('serverDetails.created')}</dt><dd>{formatDate(version.createdAt)}</dd></div>
                    <div><dt>{t('serverDetails.applied')}</dt><dd>{formatDate(version.appliedAt)}</dd></div>
                  </dl>
                  {selectedValidation && ((selectedValidation.errors?.length ?? 0) > 0 || (selectedValidation.warnings?.length ?? 0) > 0) && (
                    <div className={`form-message${selectedValidation.valid ? '' : ' form-message-error'}`} role="status">
                      <ul>{[...(selectedValidation.errors ?? []), ...(selectedValidation.warnings ?? [])].map((message, index) => <li key={index}>{message}</li>)}</ul>
                    </div>
                  )}
                  <div className="table-actions">
                    <button
                      className="small-button"
                      type="button"
                      disabled={Boolean(version.appliedAt) || configActionPending}
                      onClick={() => validateConfigMutation.mutate(version.id)}
                    >
                      {isValidating ? t('serverDetails.validating') : t('serverDetails.validate')}
                    </button>
                    {!version.appliedAt && (
                      <button
                        className="small-button"
                        type="button"
                        disabled={version.status !== 'validated' || configActionPending}
                        onClick={() => applyConfigMutation.mutate(version.id)}
                      >
                        {isApplying ? t('serverDetails.applying') : t('serverDetails.apply')}
                      </button>
                    )}
                    {version.appliedAt && (
                      <button
                        className="small-button"
                        type="button"
                        disabled={configActionPending}
                        onClick={() => reapplyConfigMutation.mutate(version.id)}
                      >
                        {isReapplying
                          ? t('serverDetails.reapplying')
                          : isCurrentConfig
                            ? t('serverDetails.applyAgain')
                            : t('serverDetails.restoreVersion', { version: version.version })}
                      </button>
                    )}
                    {!isCurrentConfig && (
                      <button
                        className="small-button"
                        type="button"
                        disabled={configActionPending}
                        onClick={() => {
                          if (version.pinned) {
                            unpinConfigVersionMutation.mutate(version.id);
                          } else {
                            pinConfigVersionMutation.mutate(version.id);
                          }
                        }}
                      >
                        {isPinning || isUnpinning
                          ? t('serverDetails.updatingPin')
                          : version.pinned
                            ? t('serverDetails.unpinConfig')
                            : t('serverDetails.pinConfig')}
                      </button>
                    )}
                    {canDeleteConfigVersion && (
                      <button
                        className="small-button"
                        type="button"
                        disabled={configActionPending}
                        onClick={() => {
                          if (window.confirm(t('serverDetails.deleteConfigConfirm', { version: version.version }))) {
                            deleteConfigVersionMutation.mutate(version.id);
                          }
                        }}
                      >
                        {isDeleting ? t('serverDetails.deletingConfig') : t('serverDetails.deleteConfig')}
                      </button>
                    )}
                  </div>
                </section>
              );
            })}
          </div>
        )}
      </div>

      <div className="panel admin-table-panel form-content-flow">
        <div className="panel-header">
          <div>
            <div className="panel-title">{t('serverDetails.applyJobs')}</div>
            <p className="panel-subtitle">{t('serverDetails.applyJobsSubtitle')}</p>
          </div>
          {applyJobsTotal > 0 && (
            <div className="deployment-history-actions">
              <button
                className="small-button deployment-history-clear"
                type="button"
                disabled={clearApplyHistoryMutation.isPending}
                onClick={() => {
                  if (window.confirm(t('serverDetails.clearDeploymentHistoryConfirm'))) {
                    clearApplyHistoryMutation.mutate();
                  }
                }}
              >
                {t('serverDetails.clearDeploymentHistory')}
              </button>
            </div>
          )}
        </div>

        <details className="server-deployment-help">
          <summary>{t('serverDetails.historyPolicy')}</summary>
          <p className="muted-text">{t('serverDetails.deploymentHistoryImmutableHint')}</p>
        </details>

        {applyJobsQuery.isError && (
          <div className="form-message form-message-error">{t('serverDetails.applyJobsLoadError')}</div>
        )}
        {clearApplyHistoryMutation.isSuccess && (
          <div className="form-message form-message-success" role="status">
            {t('serverDetails.clearDeploymentHistorySuccess')}
          </div>
        )}
        {clearApplyHistoryMutation.isError && (
          <div className="form-message form-message-error" role="alert">
            {t('serverDetails.clearDeploymentHistoryError')}
          </div>
        )}

        {applyJobsQuery.isLoading ? (
          <p className="empty-state">{t('serverDetails.loadingApplyJobs')}</p>
        ) : applyJobsQuery.isError && applyJobs.length === 0 ? null : applyJobs.length === 0 ? (
          <p className="empty-state">{t('serverDetails.noApplyJobs')}</p>
        ) : (
          <>
            <div className="server-deployment-history">
              {applyJobs.map((job: ConfigApplyJob) => {
                const version = versionsById.get(job.configVersionId);

                return (
                  <details className="server-deployment-job" key={job.id}>
                    <summary>
                      <span className="server-deployment-job-summary">
                        <StatusBadge status={job.status} />
                        <strong>{job.action === 'apply' ? t('serverDetails.deploymentAction') : job.action}</strong>
                        <span>{version ? `v${version.version}` : t('serverDetails.versionUnknown')}</span>
                        <span>{formatDate(job.createdAt)}</span>
                        {job.errorMessage && <span className="server-deployment-error">{job.errorMessage}</span>}
                      </span>
                    </summary>
                    <div className="server-deployment-job-detail">
                      {job.status === 'failed' && (
                        <div className="form-message form-message-error form-content-flow">
                          <p>{t(job.resultPayload?.failedStage === 'validate' ? 'serverDetails.deploymentNodeValidationFailed' : 'serverDetails.deploymentApplyFailed')}</p>
                          <div className="form-actions">
                            <Link className="text-link" to={`/protocol-settings/${encodeURIComponent(serverId)}`}>{t('navigation.protocolSettings')} →</Link>
                            <Link className="text-link" to={sectionPath('connection')}>{t('serverWorkspace.connection')} →</Link>
                          </div>
                        </div>
                      )}
                      <DetailRow label={t('serverDetails.versionIdentifier')}>{job.configVersionId}</DetailRow>
                      <div>{t('serverDetails.stages')}</div>
                      <StageSummary resultPayload={job.resultPayload} />
                      <div className="timestamp-stack">
                        <span>{t('serverDetails.createdValue', { value: formatDate(job.createdAt) })}</span>
                        <span>{t('serverDetails.updatedValue', { value: formatDate(job.updatedAt) })}</span>
                        <span>{t('serverDetails.completedValue', { value: formatDate(job.completedAt) })}</span>
                      </div>
                    </div>
                  </details>
                );
              })}
            </div>
            <div className="deployment-history-footer">
              <span className="deployment-history-range">
                {t('serverDetails.deploymentHistoryRange', {
                  from: applyHistoryFrom,
                  to: applyHistoryTo,
                  total: applyJobsTotal,
                })}
              </span>
              <div className="deployment-history-pagination">
                <button
                  className="small-button"
                  type="button"
                  disabled={applyHistoryPage === 0 || applyJobsQuery.isFetching}
                  onClick={() => setApplyHistoryPage((current) => Math.max(0, current - 1))}
                >
                  {t('serverDetails.deploymentHistoryPrevious')}
                </button>
                <span className="deployment-history-page-label">
                  {t('serverDetails.deploymentHistoryPage', {
                    page: applyHistoryPage + 1,
                    pages: applyHistoryPageCount,
                  })}
                </span>
                <button
                  className="small-button"
                  type="button"
                  disabled={applyHistoryPage + 1 >= applyHistoryPageCount || applyJobsQuery.isFetching}
                  onClick={() => setApplyHistoryPage((current) => current + 1)}
                >
                  {t('serverDetails.deploymentHistoryNext')}
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      </div>
      <div className="server-workspace-domain" hidden={activeSection !== 'settings'}>
      <div className="panel server-danger-zone">
        <div>
          <div className="panel-title">{t('serverDetails.dangerZoneTitle')}</div>
          <p className="panel-subtitle">{t('serverDetails.dangerZoneSubtitle')}</p>
        </div>
        <button
          className="danger-button"
          type="button"
          onClick={() => {
            setDeleteConfirmation('');
            deleteServerMutation.reset();
            setIsDeleteOpen(true);
          }}
        >
          {t('serverDetails.deleteServer')}
        </button>
      </div>

      </div>
      </div>

      {isRegistrationTokenDialogOpen && registrationToken && (
        <div
          className="subscription-qr-modal-backdrop"
          onClick={() => setIsRegistrationTokenDialogOpen(false)}
        >
          <div
            className="subscription-qr-modal agent-onboarding-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="registration-token-dialog-title"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="subscription-qr-modal-header">
              <div>
                <h3 id="registration-token-dialog-title">{t('serverDetails.agentConnectionTitle')}</h3>
              </div>
              <button
                className="registration-token-dialog-close"
                type="button"
                aria-label={t('common.close')}
                title={t('common.close')}
                onClick={() => setIsRegistrationTokenDialogOpen(false)}
              >
                ×
              </button>
            </div>
            <div className="subscription-qr-modal-body agent-onboarding-body">
              {server.agent ? (
                <div className="agent-registration-success" role="status" aria-live="polite">
                  <div>
                    <strong>{t('serverDetails.agentRegistrationSuccessTitle')}</strong>
                    <p>{t('serverDetails.agentRegistrationSuccessDescription')}</p>
                  </div>
                  <div className="detail-list">
                    <DetailRow label={t('serverDetails.labelHostname')}>{formatValue(server.agent.hostname)}</DetailRow>
                    <DetailRow label={t('serverDetails.labelAgentStatus')}><StatusBadge status={server.agent.status} /></DetailRow>
                    <DetailRow label={t('serverDetails.labelAgentVersion')}>{formatValue(server.agent.agentVersion)}</DetailRow>
                    <DetailRow label={t('serverDetails.labelLastSeenAt')}>{formatDate(server.agent.lastSeenAt)}</DetailRow>
                  </div>
                  <button className="primary-button" type="button" onClick={() => setIsRegistrationTokenDialogOpen(false)}>
                    {t('common.close')}
                  </button>
                  <Link className="text-link" to={sectionPath('services')} onClick={() => setIsRegistrationTokenDialogOpen(false)}>
                    {t('serverDetails.agentNextAction')} →
                  </Link>
                </div>
              ) : (
                <>
                  <p className="agent-onboarding-introduction">
                    {t('serverDetails.agentConnectionSubtitle')}
                  </p>
                  <div className="agent-purpose-summary" aria-label={t('serverDetails.agentPurposeLabel')}>
                    <span>{t('serverDetails.agentPurposeDeploy')}</span>
                    <span>{t('serverDetails.agentPurposeMonitor')}</span>
                    <span>{t('serverDetails.agentPurposeTraffic')}</span>
                  </div>
                  <ol className="agent-onboarding-steps">
                    <li><strong>{t('serverDetails.agentStepPrepareTitle')}</strong><span>{t('serverDetails.agentStepPrepareDescription')}</span></li>
                    <li>
                      <strong>{t('serverDetails.agentStepInstallTitle')}</strong>
                      {setupCommand ? (
                        <>
                          <span>{t('serverDetails.agentStepInstallDescription')}</span>
                          <pre className="code-block agent-setup-command">{setupCommand}</pre>
                          <div className="agent-setup-actions">
                            <button
                              className="primary-button"
                              type="button"
                              aria-label={t('serverDetails.copySetupCommand')}
                              onClick={() => void copySetupCommand(setupCommand)}
                            >
                              {t('serverDetails.copySetupCommand')}
                            </button>
                            {isSetupCommandCopied && (
                              <span role="status" aria-live="polite">{t('serverDetails.setupCommandCopied')}</span>
                            )}
                          </div>
                        </>
                      ) : (
                        <div className="form-message form-message-error" role="alert">
                          <strong>{t('serverDetails.bootstrapUnavailableTitle')}</strong>
                          <p>{t('serverDetails.bootstrapUnavailableDescription')}</p>
                        </div>
                      )}
                    </li>
                    {setupCommand && <li><strong>{t('serverDetails.agentStepWaitTitle')}</strong><span>{t('serverDetails.agentStepWaitDescription')}</span></li>}
                  </ol>

                  {setupCommand && <div className="agent-registration-waiting" role="status" aria-live="polite">
                    <div><strong>{t('serverDetails.waitingForAgent')}</strong><p>{t('serverDetails.waitingForAgentDescription')}</p></div>
                    <button className="small-button" type="button" aria-label={t('serverDetails.checkAgentStatus')} disabled={serverQuery.isFetching} onClick={() => void checkAgentStatus()}>{serverQuery.isFetching ? t('serverDetails.checkingAgentStatus') : t('serverDetails.checkAgentStatus')}</button>
                  </div>}
                  {setupCommand && statusCheckError && <div className="form-message form-message-error" role="alert">{t('serverDetails.agentStatusCheckError')}</div>}
                  {setupCommand && <p className="muted-text">{t('serverDetails.bootstrapRetryHint')}</p>}

                  <details className="server-deployment-help">
                    <summary>{t('serverDetails.manualRegistrationDetails')}</summary>
                    <p>{t(setupCommand ? 'serverDetails.sameRegistrationToken' : 'serverDetails.tokenWithoutBootstrap')}</p>
                    <RegistrationTokenResult
                      registrationToken={registrationToken}
                      configSnippet={configSnippet}
                      onCopy={() => void copyRegistrationToken()}
                      isCopied={isRegistrationTokenCopied}
                      isConfigCollapsible
                    />
                  </details>
                  <div className="agent-setup-actions">
                    <button
                      className="small-button"
                      type="button"
                      disabled={registrationTokenMutation.isPending}
                      onClick={() => registrationTokenMutation.mutate()}
                    >
                      {registrationTokenMutation.isPending
                        ? t('serverDetails.regeneratingRegistrationToken')
                        : t('serverDetails.regenerateRegistrationToken')}
                    </button>
                    <span className="muted-text">{t('serverDetails.registrationTokenRotationHint')}</span>
                  </div>
                  {registrationTokenMutation.isError && (
                    <div className="form-message form-message-error" role="alert">
                      {t('serverDetails.registrationTokenError')}
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {isDeleteOpen && (
        <div className="server-delete-modal-backdrop">
          <div
            className="server-delete-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-server-title"
          >
            <div>
              <h2 id="delete-server-title">{t('serverDetails.deleteTitle')}</h2>
              <p>{t('serverDetails.deleteWarning', { name: server.name })}</p>
            </div>

            <label className="field">
              <span>{t('serverDetails.deleteConfirmationLabel', { name: server.name })}</span>
              <input
                autoFocus
                value={deleteConfirmation}
                onChange={(event) => setDeleteConfirmation(event.target.value)}
                disabled={deleteServerMutation.isPending}
              />
            </label>

            {deleteServerMutation.isError && (
              <div className="form-message form-message-error" role="alert">
                {getDeleteErrorMessage(deleteServerMutation.error)}
              </div>
            )}

            <div className="form-actions">
              <button
                className="danger-button"
                type="button"
                disabled={!canDeleteServer}
                onClick={() => deleteServerMutation.mutate()}
              >
                {deleteServerMutation.isPending
                  ? t('serverDetails.deleting')
                  : t('serverDetails.confirmDelete')}
              </button>
              <button
                className="small-button"
                type="button"
                disabled={deleteServerMutation.isPending}
                onClick={() => {
                  setIsDeleteOpen(false);
                  setDeleteConfirmation('');
                  deleteServerMutation.reset();
                }}
              >
                {t('common.cancel')}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
