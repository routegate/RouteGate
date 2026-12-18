import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  cancelCredentialRevocation,
  getCredentialRevocationPreview,
  getCredentialRevocationStatus,
  prepareCredentialRevocation,
  stageCredentialRevocation,
} from '../../entities/vpnAccount/api/credentialRevocationApi';
import { ApiError } from '../../shared/api/client';
import { useLocale } from '../../shared/i18n/useLocale';
import { Notice } from '../../shared/ui/Notice';
import { Section } from '../../shared/ui/Section';

const messages = {
  en: {
    title: 'Revoke VPN credentials',
    target: (node: string) => `Selected node: ${node}`,
    restart: 'Applying the removal restarts the shared sing-box process and briefly disconnects other accounts on this node.',
    acknowledge: 'I understand the impact of restarting sing-box',
    prepare: 'Prepare revocation',
    preview: 'Review the removal of this account from the applied VLESS / Reality configuration.',
    baseline: 'Applied version',
    hash: 'Candidate hash',
    approve: 'I approve this candidate and the shared restart',
    stage: 'Prepare signing decision',
    cancel: 'Cancel preparation',
    cancelled: 'Preparation cancelled.',
    unsigned: 'Send the unsigned decision to your independent signer before it expires. Runtime revocation is pending.',
    download: 'Download unsigned decision',
    expiry: (time: string) => `Approval expires at ${time}.`,
    expired: 'Approval expired. Cancel the preparation and start again.',
    pending: 'Coordinator issued the job. Waiting for independent confirmation of VPN access removal.',
    confirmed: 'Independent verification confirmed VPN access removal for this operation.',
    actionError: 'The revocation action was refused. Check the current operation before retrying.',
    previewError: 'The prepared configuration could not be verified. You can cancel the preparation before Coordinator issues the job.',
    statusError: 'Could not read VPN credential revocation status.',
    retry: 'Refresh status',
    busy: 'Working…',
  },
  ru: {
    title: 'Отозвать VPN-учётные данные',
    target: (node: string) => `Выбранный узел: ${node}`,
    restart: 'Применение отзыва перезапустит общий процесс sing-box и кратковременно разорвёт соединения других аккаунтов на этом узле.',
    acknowledge: 'Я понимаю последствия перезапуска sing-box',
    prepare: 'Подготовить отзыв',
    preview: 'Проверьте удаление этого аккаунта из применённой конфигурации VLESS / Reality.',
    baseline: 'Применённая версия',
    hash: 'Хеш кандидата',
    approve: 'Подтверждаю этот вариант конфигурации и общий перезапуск',
    stage: 'Подготовить решение для подписи',
    cancel: 'Отменить подготовку',
    cancelled: 'Подготовка отменена.',
    unsigned: 'Передайте решение на независимую подпись до истечения срока согласования. Отзыв VPN-доступа ещё ожидает подтверждения.',
    download: 'Скачать решение для подписи',
    expiry: (time: string) => `Согласование действует до ${time}.`,
    expired: 'Срок согласования истёк. Отмените подготовку и начните заново.',
    pending: 'Coordinator выдал задание. Ожидается независимое подтверждение отзыва VPN-доступа.',
    confirmed: 'Независимая проверка подтвердила отзыв VPN-доступа для этой операции.',
    actionError: 'Действие отклонено. Проверьте текущее состояние операции перед повтором.',
    previewError: 'Проверить подготовленную конфигурацию не удалось. Подготовку можно отменить до выдачи задания Coordinator.',
    statusError: 'Не удалось получить состояние отзыва VPN-учётных данных.',
    retry: 'Обновить состояние',
    busy: 'Выполняется…',
  },
};

const statusKey = (accountId: string) => ['credential-revocation', accountId];

export function useCredentialRevocationStatus(accountId: string, enabled: boolean) {
  return useQuery({
    queryKey: statusKey(accountId),
    queryFn: () => getCredentialRevocationStatus(accountId),
    enabled,
    retry: false,
    refetchInterval: ({ state: { data } }) =>
      data?.state === 'prepared' || data?.state === 'awaiting_confirmation' ? 5000 : false,
  });
}

export function CredentialRevocationPanel({ accountId, disabled, status }: {
  accountId: string;
  disabled: boolean;
  status: ReturnType<typeof useCredentialRevocationStatus>;
}) {
  const { locale } = useLocale();
  const copy = messages[locale];
  const client = useQueryClient();
  const operation = status.data;
  const operationId = operation?.operationId;
  const prepared = operation?.state === 'prepared';
  const preview = useQuery({
    queryKey: ['credential-revocation-preview', accountId, operationId],
    queryFn: () => getCredentialRevocationPreview(operationId!),
    enabled: prepared && Boolean(operationId),
    retry: false,
  });
  const reviewed = preview.isSuccess && preview.data.operationId === operationId &&
    preview.data.accountId === accountId && preview.data.serverId === operation?.serverId ? preview.data : undefined;
  const [acknowledged, setAcknowledged] = useState<typeof operation>();
  const [approved, setApproved] = useState<typeof reviewed>();
  const [cancelled, setCancelled] = useState(false);
  const [expired, setExpired] = useState(false);

  const action = useMutation({
    mutationFn: async (kind: 'prepare' | 'stage' | 'cancel') => {
      if (kind === 'prepare' && acknowledged === operation && operation?.state === 'ready') {
        await prepareCredentialRevocation(accountId, operation);
        return;
      }
      if (kind === 'stage' && reviewed && approved === reviewed && !expired) {
        return stageCredentialRevocation(reviewed);
      }
      if (kind === 'cancel' && prepared && operationId) {
        await cancelCredentialRevocation(operationId);
        return;
      }
      throw new Error('Invalid credential revocation transition');
    },
    onSuccess: async (_, kind) => {
      setAcknowledged(undefined);
      setApproved(undefined);
      setCancelled(kind === 'cancel');
      await client.invalidateQueries({ queryKey: statusKey(accountId) });
    },
    onError: () => client.invalidateQueries({ queryKey: statusKey(accountId) }),
  });

  const decision = prepared && action.data?.operationId === operationId ? action.data : undefined;
  const expiresAt = decision ? decision.expiresAtUnixMicros / 1000
    : operation?.approvalExpiresAt ? Date.parse(operation.approvalExpiresAt) : undefined;
  useEffect(() => {
    setExpired(Boolean(expiresAt && expiresAt <= Date.now()));
    if (!expiresAt || expiresAt <= Date.now()) return;
    const timeout = window.setTimeout(() => setExpired(true), expiresAt - Date.now());
    return () => window.clearTimeout(timeout);
  }, [expiresAt]);

  if (status.error instanceof ApiError && [403, 404].includes(status.error.status)) return null;
  if (!status.isError && (!operation || operation.state === 'unavailable')) return null;
  const busy = disabled || action.isPending || status.isError;

  function downloadDecision() {
    if (!decision || !expiresAt || Date.now() >= expiresAt) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(decision, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `routegate-revocation-${decision.operationId}.json`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <Section title={copy.title}>
      {status.isError && <Notice tone="error" announcement="polite">{copy.statusError}</Notice>}
      {action.isError && <Notice tone="error" announcement="assertive">{copy.actionError}</Notice>}
      {cancelled && operation?.state === 'ready' && <Notice tone="info" announcement="polite">{copy.cancelled}</Notice>}
      {operation?.serverName && <p>{copy.target(operation.serverName)}</p>}
      {operation?.state === 'ready' && (
        <>
          <Notice tone="warning">{copy.restart}</Notice>
          <label className="credential-revocation-consent">
            <input type="checkbox" checked={acknowledged === operation} disabled={busy} onChange={event => setAcknowledged(event.target.checked ? operation : undefined)} />
            {copy.acknowledge}
          </label>
          <div className="form-actions">
            <button type="button" className="primary-button" disabled={busy || acknowledged !== operation} onClick={() => action.mutate('prepare')}>{copy.prepare}</button>
          </div>
        </>
      )}
      {prepared && (
        <>
          {preview.isPending && <p aria-live="polite">{copy.busy}</p>}
          {preview.isError && <Notice tone="warning">{copy.previewError}</Notice>}
          {reviewed && (
            <>
              <p>{copy.preview}</p>
              <dl className="credential-revocation-details">
                <dt>{copy.baseline}</dt><dd><code>{reviewed.baselineVersionId}</code></dd>
                <dt>{copy.hash}</dt><dd><code>{reviewed.candidateHash}</code></dd>
              </dl>
            </>
          )}
          {expired && <Notice tone="warning">{copy.expired}</Notice>}
          {decision && !expired && <Notice tone="info">{copy.unsigned}</Notice>}
          {expiresAt && !expired && <p>{copy.expiry(new Date(expiresAt).toLocaleTimeString(locale))}</p>}
          {reviewed && !decision && !expired && (
            <>
              <Notice tone="warning">{copy.restart}</Notice>
              <label className="credential-revocation-consent">
                <input type="checkbox" checked={approved === reviewed} disabled={busy} onChange={event => setApproved(event.target.checked ? reviewed : undefined)} />
                {copy.approve}
              </label>
            </>
          )}
          <div className="form-actions">
            {reviewed && !decision && !expired && (
              <button type="button" className="primary-button" disabled={busy || approved !== reviewed} onClick={() => action.mutate('stage')}>{copy.stage}</button>
            )}
            {decision && !expired && <button type="button" className="primary-button" disabled={busy} onClick={downloadDecision}>{copy.download}</button>}
            <button type="button" className="small-button" disabled={busy} onClick={() => action.mutate('cancel')}>{copy.cancel}</button>
          </div>
        </>
      )}
      {operation?.state === 'awaiting_confirmation' && <Notice tone="info" announcement="polite">{copy.pending}</Notice>}
      {operation?.state === 'confirmed' && <Notice tone="success" announcement="polite">{copy.confirmed}</Notice>}
      {status.isError && <button type="button" className="small-button" onClick={() => void status.refetch()}>{copy.retry}</button>}
    </Section>
  );
}
