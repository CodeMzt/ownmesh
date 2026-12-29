import { useMemo, useState, type FormEvent } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import {
  invalidateSessionQueries,
  invalidateTrustedQueries,
  useOverviewQuery,
  useRestoreStatusQuery,
  useSessionsQuery,
  useTrustedDevicesQuery,
} from '@/api/queries';
import type { SessionRow, TrustedDeviceKey } from '@/api/types';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Badge, StatusPill } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { TextField } from '@/components/ui/Field';
import { SkeletonRows } from '@/components/ui/Skeleton';
import { EmptyState, ErrorState } from '@/components/ui/States';
import { TabList, tabId, tabPanelId, type TabItem } from '@/components/ui/Tabs';
import { formatDateTime } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { PageHeader } from '@/app/layout/PageHeader';
import { Link, useRouter } from '@/app/router';
import { useRuntime, useStepUpRunner, useToasts } from '@/app/providers/runtime';
import { sha256Hex } from '@/lib/locator';
import { base64UrlDecode, createDeviceKey, deleteDeviceKey, isDeviceKeySupported, readDeviceKeyMetadata, rememberDeviceKey, signChallenge } from '@/platform/deviceKey';
import { isStepUpCancelled } from '@/stores/stepUp';
import './security.css';

type SecurityTab = 'sessions' | 'trusted' | 'account';
const TABS: readonly SecurityTab[] = ['sessions', 'trusted', 'account'];
const TAB_ANCHORS: Record<SecurityTab, string> = { sessions: 'sessions', trusted: 'trusted', account: 'account' };
const KNOWN_AUDIT_ACTIONS = new Set([
  'rename', 'enroll', 'disable', 'enable', 'revoke', 'reset-enrollment', 'rotate-token', 'rotate-credential',
  'enroll-target', 'rotate-host-key', 'set-egress', 'recheck', 'set-access', 'step-up', 'revoke-session',
]);

function auditActionLabel(action: string, t: ReturnType<typeof useI18n>['t']): string {
  return t(KNOWN_AUDIT_ACTIONS.has(action) ? `audit.action.${action}` : 'audit.action.other');
}

function keyKindLabel(kind: string | null, t: ReturnType<typeof useI18n>['t']): string {
  switch (kind) {
    case 'admin_login':
      return t('security.loginKey');
    case 'ssh_access':
      return t('security.remoteKey');
    case 'client':
      return t('devices.kindClient');
    case 'target':
      return t('devices.kindTarget');
    case 'infrastructure':
      return t('devices.kindInfrastructure');
    case 'proxy_only':
      return t('devices.kindProxyOnly');
    default:
      return t('common.unknown');
  }
}

function localKeyId(): string {
  try {
    if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  } catch {
    /* ignore */
  }
  return `browser-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/* ------------------------------------------------------------------------- */
/* Active sessions                                                            */
/* ------------------------------------------------------------------------- */
function SessionsPanel() {
  const { t, locale } = useI18n();
  const { api, queryClient } = useRuntime();
  const toasts = useToasts();
  const sessionsQuery = useSessionsQuery(true);
  const [rowBusy, setRowBusy] = useState<string | null>(null);
  const [rowError, setRowError] = useState<{ id: string; key: string } | null>(null);
  const [othersOpen, setOthersOpen] = useState(false);
  const [othersBusy, setOthersBusy] = useState(false);
  const [othersError, setOthersError] = useState<string | null>(null);

  const data = sessionsQuery.data;
  const sessions = useMemo(() => data?.sessions ?? [], [data]);
  const others = useMemo(() => sessions.filter((s) => !s.current), [sessions]);

  const revokeOne = async (row: SessionRow) => {
    if (rowBusy) return;
    setRowBusy(row.id);
    setRowError(null);
    try {
      await api.sessions.revoke(row.id);
      invalidateSessionQueries(queryClient);
      toasts.success('security.sessionRevoked');
    } catch (error) {
      setRowError({ id: row.id, key: errorMessageKey(error) });
    } finally {
      setRowBusy(null);
    }
  };

  const revokeOthers = async () => {
    if (othersBusy || others.length === 0) return;
    setOthersBusy(true);
    setOthersError(null);
    const results = await Promise.allSettled(others.map((s) => api.sessions.revoke(s.id)));
    setOthersBusy(false);
    invalidateSessionQueries(queryClient);
    const failed = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
    if (failed) {
      setOthersError(errorMessageKey(failed.reason));
      return;
    }
    setOthersOpen(false);
    toasts.success('security.signOutOthersDone');
  };

  return (
    <div className="sec-stack">
      {data ? (
        <div className="sec-status-row">
          <span className="sec-status-item">
            <span className="sec-status-label">{t('security.totpStatus')}</span>
            <Badge tone={data.totpEnabled ? 'ok' : 'neutral'}>{data.totpEnabled ? t('security.totpEnabled') : t('security.totpDisabled')}</Badge>
          </span>
          <span className="sec-status-item">
            <span className="sec-status-label">{t('security.httpsStatus')}</span>
            <Badge tone={data.https ? 'ok' : 'warn'}>{data.https ? t('security.httpsOn') : t('security.httpsOff')}</Badge>
          </span>
        </div>
      ) : null}
      {data && !data.https ? <Notice tone="warn">{t('security.httpsOffHint')}</Notice> : null}

      <section className="om-card" aria-labelledby="sec-sessions-title">
        <div className="om-card__head">
          <div>
            <h2 id="sec-sessions-title" className="om-card__title">
              {t('security.activeSessions')}
            </h2>
            <p className="om-card__subtitle">{data?.totpEnabled ? t('security.sessionsTotpOn') : t('security.sessionsTotpOff')}</p>
          </div>
          <div className="om-card__actions">
            <Button
              variant="secondary"
              size="sm"
              icon="log-out"
              disabled={others.length === 0 || othersBusy || rowBusy !== null}
              onClick={() => {
                setOthersError(null);
                setOthersOpen(true);
              }}
            >
              {t('security.signOutOthers')}
            </Button>
          </div>
        </div>

        {sessionsQuery.isLoading && !data ? (
          <SkeletonRows rows={3} />
        ) : sessionsQuery.isError && !data ? (
          <ErrorState
            compact
            error={sessionsQuery.error}
            title={t('security.sessionsLoadFailed')}
            onRetry={() => void sessionsQuery.refetch()}
          />
        ) : (
          <>
            {sessionsQuery.isError ? (
              <Notice tone="warn" live action={<Button size="sm" icon="refresh" onClick={() => void sessionsQuery.refetch()}>{t('common.retry')}</Button>}>
                {t(errorMessageKey(sessionsQuery.error))}
              </Notice>
            ) : null}
            {sessions.length === 0 ? (
              <EmptyState icon="shield" title={t('security.sessionsEmptyOthers')} />
            ) : (
              <ul className="sec-list">
                {sessions.map((row) => (
                  <li key={row.id} className={['sec-row', row.current ? 'is-current' : ''].filter(Boolean).join(' ')}>
                    <div className="sec-row__icon" aria-hidden="true">
                      <Icon name="monitor" size={18} />
                    </div>
                    <div className="sec-row__main">
                      <div className="sec-row__title-line">
                        <span className="sec-row__title om-truncate">{row.device ?? row.deviceId ?? t('common.unknown')}</span>
                        {row.current ? (
                          <StatusPill tone="accent" dot="solid">
                            {t('security.current')}
                          </StatusPill>
                        ) : null}
                        <Badge tone={row.fresh ? 'ok' : 'neutral'}>{row.fresh ? t('security.sessionFresh') : t('security.sessionNotFresh')}</Badge>
                      </div>
                      <dl className="sec-row__meta">
                        {row.address ? (
                          <div>
                            <dt>{t('security.sessionAddress')}</dt>
                            <dd className="om-mono">{row.address}</dd>
                          </div>
                        ) : null}
                        <div>
                          <dt>{t('security.sessionCreated')}</dt>
                          <dd>{formatDateTime(row.createdAt, locale)}</dd>
                        </div>
                        <div>
                          <dt>{t('security.sessionLastUsed')}</dt>
                          <dd>{formatDateTime(row.lastUsedAt, locale)}</dd>
                        </div>
                        {row.freshUntil ? (
                          <div>
                            <dt>{t('security.sessionFresh')}</dt>
                            <dd>{formatDateTime(row.freshUntil, locale)}</dd>
                          </div>
                        ) : null}
                      </dl>
                      {rowError && rowError.id === row.id ? (
                        <Notice tone="danger" live>
                          {t(rowError.key)}
                        </Notice>
                      ) : null}
                    </div>
                    {!row.current ? (
                      <div className="sec-row__actions">
                        <Button
                          variant="secondary"
                          size="sm"
                          icon="log-out"
                          onClick={() => void revokeOne(row)}
                          loading={rowBusy === row.id}
                          loadingLabel={t('common.working')}
                          disabled={rowBusy !== null || othersBusy}
                        >
                          {t('security.signOutSession')}
                        </Button>
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
            {data && others.length === 0 ? <p className="sec-hint">{t('security.sessionsEmptyOthers')}</p> : null}
          </>
        )}
      </section>

      <ConfirmDialog
        open={othersOpen}
        onCancel={() => {
          if (!othersBusy) setOthersOpen(false);
        }}
        onConfirm={() => void revokeOthers()}
        busy={othersBusy}
        tone="danger"
        title={t('security.signOutOthersTitle')}
        body={t('security.signOutOthersBody')}
        confirmLabel={t('security.signOutOthers')}
      >
        {othersError ? (
          <Notice tone="danger" live>
            {t(othersError)}
          </Notice>
        ) : null}
      </ConfirmDialog>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* Trusted devices                                                            */
/* ------------------------------------------------------------------------- */
// Older browsers saved the public point but not the server-issued ID.
// Keep labels out of this decision, even when only one key is listed.
function browserKeyId(meta: ReturnType<typeof readDeviceKeyMetadata>, keys: TrustedDeviceKey[]) {
  if (!meta) return null;
  if (meta.registrationId) return meta.registrationId;
  try {
    const point = base64UrlDecode(meta.publicKey);
    if (point.length !== 65 || point[0] !== 4) return null;
    const fingerprint = sha256Hex(point);
    const matches = keys.filter((k) => k.kind === 'admin_login' && k.publicPointSha256 === fingerprint);
    return matches.length === 1 ? matches[0].id : null;
  } catch {
    return null;
  }
}

function TrustedPanel() {
  const { t, locale } = useI18n();
  const { api, queryClient } = useRuntime();
  const stepUp = useStepUpRunner();
  const toasts = useToasts();
  const query = useTrustedDevicesQuery(true);
  const [revokeTarget, setRevokeTarget] = useState<TrustedDeviceKey | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const [localKey, setLocalKey] = useState(() => __BUILD_TARGET__ === 'web' ? readDeviceKeyMetadata() : null);
  const [forgetOpen, setForgetOpen] = useState(false);
  const forgetLocal = async () => {
    if (localKey) await deleteDeviceKey(localKey.deviceId);
    setLocalKey(readDeviceKeyMetadata());
    setForgetOpen(false);
  };
  const [label, setLabel] = useState('');
  const [regBusy, setRegBusy] = useState(false);
  const [regError, setRegError] = useState<string | null>(null);

  const data = query.data;
  const keys = data?.keys ?? [];
  const browserKey = browserKeyId(localKey, keys);
  const [revokeTitle, revokeBody] = revokeTarget?.kind === 'ssh_access'
    ? ['security.revokeRemoteKeyTitle', 'security.revokeRemoteKeyBody']
    : revokeTarget?.kind === 'admin_login'
      ? ['security.revokeLoginKeyTitle', 'security.revokeLoginKeyBody']
      : ['security.revokeKeyTitle', 'security.revokeKeyBody'];

  const confirmRevoke = async () => {
    if (!revokeTarget || revokeBusy) return;
    setRevokeBusy(true);
    setRevokeError(null);
    try {
      await stepUp.run(() => api.trustedDevices.revoke(revokeTarget.id));
      if (revokeTarget.kind === 'admin_login' && browserKey === revokeTarget.id) {
        await forgetLocal();
      }
      invalidateTrustedQueries(queryClient);
      toasts.success('security.revokeKeyDone');
      setRevokeTarget(null);
    } catch (error) {
      if (isStepUpCancelled(error)) return;
      setRevokeError(errorMessageKey(error));
    } finally {
      setRevokeBusy(false);
    }
  };

  const registerBrowser = async (event: FormEvent) => {
    event.preventDefault();
    if (regBusy) return;
    setRegError(null);
    if (!isDeviceKeySupported()) {
      setRegError('security.browserKeyUnsupported');
      return;
    }
    setRegBusy(true);
    let createdKeyId: string | null = null;
    try {
      const challenge = await stepUp.run(() => api.pairing.challenge('register'));
      // A different tab may have finished registering while we confirmed the password.
      const existing = readDeviceKeyMetadata();
      if (existing) {
        setLocalKey(existing);
        invalidateTrustedQueries(queryClient);
        return;
      }
      const meta = await createDeviceKey(localKeyId(), label.trim());
      createdKeyId = meta.deviceId;
      const signature = await signChallenge(meta.deviceId, challenge.message);
      const registered = await stepUp.run(() =>
        api.pairing.register({
          nonce: challenge.nonce,
          public: meta.publicKey,
          signature,
          label: label.trim() || undefined,
        }),
      );
      if (registered.kind !== 'admin_login' || !registered.id) throw new Error('invalid_registration');
      setLocalKey(rememberDeviceKey(meta, registered.id));
      createdKeyId = null;
      invalidateTrustedQueries(queryClient);
      setLabel('');
      toasts.success('security.registered');
    } catch (error) {
      if (createdKeyId) await deleteDeviceKey(createdKeyId);
      if (isStepUpCancelled(error)) return;
      if (isApiError(error) && error.code === 'key_limit_reached') setRegError('security.keyLimitReached');
      else if (isApiError(error) && error.code === 'duplicate_key') setRegError('security.duplicateKey');
      else setRegError(errorMessageKey(error));
    } finally {
      setRegBusy(false);
    }
  };

  return (
    <div className="sec-stack">
      <section className="om-card" aria-labelledby="sec-trusted-title">
        <div className="om-card__head">
          <div>
            <h2 id="sec-trusted-title" className="om-card__title">
              {t('security.trustedDevices')}
            </h2>
            {data?.limit !== null && data?.limit !== undefined ? (
              <p className="om-card__subtitle">{t('security.keyLimit', { limit: data.limit })}</p>
            ) : null}
          </div>
        </div>
        {query.isLoading && !data ? (
          <SkeletonRows rows={3} />
        ) : query.isError && !data ? (
          <ErrorState compact error={query.error} onRetry={() => void query.refetch()} />
        ) : keys.length === 0 ? (
          <EmptyState icon="key" title={t('security.noTrustedDevices')} body={t('security.trustedEmptyBody')} />
        ) : (
          <ul className="sec-list">
            {keys.map((key) => (
              <li key={key.id} className="sec-row">
                <div className="sec-row__icon" aria-hidden="true">
                  <Icon name="key" size={18} />
                </div>
                <div className="sec-row__main">
                  <div className="sec-row__title-line">
                    <span className="sec-row__title om-truncate">{key.label ?? key.device ?? key.id}</span>
                    <Badge tone="neutral">{keyKindLabel(key.kind, t)}</Badge>
                    {key.kind === 'admin_login' && key.id === browserKey ? (
                      <Badge tone="ok">{t('security.thisBrowser')}</Badge>
                    ) : null}
                  </div>
                  <dl className="sec-row__meta">
                    <div>
                      <dt>{t('security.trustedColDevice')}</dt>
                      <dd>{key.device ?? t('common.unknown')}</dd>
                    </div>
                    <div>
                      <dt>{t('security.trustedColCreated')}</dt>
                      <dd>{formatDateTime(key.createdAt, locale)}</dd>
                    </div>
                    <div>
                      <dt>{t('security.trustedColLastUsed')}</dt>
                      <dd>{key.lastUsedAt ? formatDateTime(key.lastUsedAt, locale) : t('security.keyNeverUsed')}</dd>
                    </div>
                  </dl>
                </div>
                <div className="sec-row__actions">
                  <Button
                    variant="danger"
                    size="sm"
                    icon="trash"
                    onClick={() => {
                      setRevokeError(null);
                      setRevokeTarget(key);
                    }}
                  >
                    {t('security.revokeKey')}
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {__BUILD_TARGET__ === 'web' ? (
        <section className="om-card" aria-labelledby="sec-register-title">
          <div className="om-card__head">
            <div>
              <h2 id="sec-register-title" className="om-card__title">
                {t('security.registerThisBrowser')}
              </h2>
              <p className="om-card__subtitle">{t('security.registerBody')}</p>
            </div>
          </div>
          {localKey ? (
            <>
              <Notice tone="info" icon="key">{t('security.alreadyRegistered')}</Notice>
              {data && !keys.some((key) => key.kind === 'admin_login' && key.id === browserKey) ? (
                <Button variant="secondary" size="sm" onClick={() => setForgetOpen(true)}>
                  {t('security.forgetLocal')}
                </Button>
              ) : null}
              <ConfirmDialog
                open={forgetOpen}
                title={t('security.forgetLocalTitle')}
                body={t('security.forgetLocalBody')}
                confirmLabel={t('security.forgetLocal')}
                tone="danger"
                onConfirm={() => void forgetLocal()}
                onCancel={() => setForgetOpen(false)}
              />
            </>
          ) : (
            <form className="om-form sec-register-form" onSubmit={(e) => void registerBrowser(e)} noValidate>
              {regError ? (
                <Notice tone="danger" live>
                  <span data-testid="register-error">{t(regError)}</span>
                </Notice>
              ) : null}
              <TextField
                label={t('security.registerLabel')}
                placeholder={t('security.registerLabelPlaceholder')}
                value={label}
                onChange={(event) => setLabel(event.target.value)}
                maxLength={64}
                hint={t('common.optional')}
                disabled={regBusy}
              />
              <div className="sec-register-form__actions">
                <Button type="submit" variant="secondary" icon="key" loading={regBusy} loadingLabel={t('common.working')} data-testid="register-browser">
                  {t('security.registerAction')}
                </Button>
              </div>
            </form>
          )}
        </section>
      ) : null}

      <ConfirmDialog
        open={revokeTarget !== null}
        onCancel={() => {
          if (!revokeBusy) setRevokeTarget(null);
        }}
        onConfirm={() => void confirmRevoke()}
        busy={revokeBusy}
        tone="danger"
        title={t(revokeTitle, { name: revokeTarget?.label ?? revokeTarget?.device ?? revokeTarget?.id ?? '' })}
        body={t(revokeBody)}
        confirmLabel={t('security.revokeKey')}
      >
        {revokeError ? (
          <Notice tone="danger" live>
            {t(revokeError)}
          </Notice>
        ) : null}
      </ConfirmDialog>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* Admin & audit                                                              */
/* ------------------------------------------------------------------------- */
const AUDIT_LIMIT = 12;

function AccountPanel() {
  const { t, locale } = useI18n();
  const sessionsQuery = useSessionsQuery(true);
  const overviewQuery = useOverviewQuery();
  const data = sessionsQuery.data;
  const overview = overviewQuery.data;
  const activity = overview?.activity ?? [];
  const auditAvailable = !overviewQuery.isError && overview !== undefined && activity.length > 0;

  return (
    <div className="sec-stack">
      <section className="om-card" aria-labelledby="sec-admin-title">
        <div className="om-card__head">
          <div>
            <h2 id="sec-admin-title" className="om-card__title">
              {t('security.adminTitle')}
            </h2>
          </div>
        </div>
        <div className="sec-stack">
          <Notice tone="info" icon="info">
            {t('security.adminUnavailable')}
          </Notice>
          <dl className="om-keyval">
            <dt>{t('security.totpStatus')}</dt>
            <dd>
              <Badge tone={data?.totpEnabled ? 'ok' : 'neutral'}>{data?.totpEnabled ? t('security.totpEnabled') : t('security.totpDisabled')}</Badge>
            </dd>
            <dt>{t('security.httpsStatus')}</dt>
            <dd>
              <Badge tone={data?.https ? 'ok' : 'warn'}>{data?.https ? t('security.httpsOn') : t('security.httpsOff')}</Badge>
              <p className="sec-hint">{data?.https ? t('security.httpsOnHint') : t('security.httpsOffHint')}</p>
            </dd>
          </dl>
        </div>
      </section>

      <section className="om-card" aria-labelledby="sec-audit-title">
        <div className="om-card__head">
          <div>
            <h2 id="sec-audit-title" className="om-card__title">
              {t('security.auditTitle')}
            </h2>
            {auditAvailable ? <p className="om-card__subtitle">{t('security.auditCount', { count: activity.length })}</p> : null}
          </div>
        </div>
        {overviewQuery.isLoading ? (
          <SkeletonRows rows={3} />
        ) : auditAvailable ? (
          <>
            <p className="sec-hint sec-audit-source">{t('security.auditRecent')}</p>
            <ul className="sec-audit-list">
              {activity.slice(0, AUDIT_LIMIT).map((event, index) => (
                <li key={event.id ?? `${event.at ?? 't'}-${index}`} className="sec-audit-row">
                  <span className="sec-audit-row__icon" aria-hidden="true">
                    <Icon name="clock" size={15} />
                  </span>
                  <div className="sec-audit-row__main">
                    <p className="sec-audit-row__title">{auditActionLabel(event.action, t)}</p>
                    <p className="sec-audit-row__meta">
                      {[event.device, event.actor ? `${t('audit.actor')}: ${event.actor}` : null, formatDateTime(event.at, locale)]
                        .filter(Boolean)
                        .join(' · ')}
                    </p>
                  </div>
                </li>
              ))}
            </ul>
          </>
        ) : (
          <EmptyState icon="file-text" title={t('security.auditUnavailable')} body={t('security.auditUnavailableHint')} />
        )}
      </section>

      <section className="om-card sec-perm-link" aria-labelledby="sec-perm-link-title">
        <div>
          <h2 id="sec-perm-link-title" className="om-card__title">
            {t('permissions.title')}
          </h2>
          <p className="om-card__subtitle">{t('permissions.subtitle')}</p>
        </div>
        <Link to="/permissions" className="om-btn om-btn--secondary">
          <Icon name="shield-check" size={16} />
          <span className="om-btn__label">{t('permissions.editRule')}</span>
          <Icon name="arrow-right" size={14} />
        </Link>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* Page                                                                       */
/* ------------------------------------------------------------------------- */
export default function SecurityPage() {
  const { t } = useI18n();
  const { location, navigate } = useRouter();
  const sessionsQuery = useSessionsQuery(true);
  const trustedQuery = useTrustedDevicesQuery(true);
  const restore = useRestoreStatusQuery();
  const quarantined = restore.data?.quarantined === true;
  const idBase = 'security-tabs';

  const hashTab = location.hash.replace('#', '');
  const activeTab: SecurityTab = TABS.includes(hashTab as SecurityTab) ? (hashTab as SecurityTab) : 'sessions';

  const tabs: TabItem[] = [
    { id: 'sessions', label: t('security.tabSessions'), count: sessionsQuery.data?.sessions.length },
    { id: 'trusted', label: t('security.tabTrusted'), count: trustedQuery.data?.keys.length },
    { id: 'account', label: t('security.tabAccount') },
  ];

  const setTab = (id: string) => {
    if (!TABS.includes(id as SecurityTab)) return;
    navigate(`/security#${TAB_ANCHORS[id as SecurityTab]}`, { replace: true });
  };

  const refresh = () => {
    void sessionsQuery.refetch();
    void trustedQuery.refetch();
  };

  return (
    <>
      <PageHeader
        title={t('security.title')}
        actions={
          <Button variant="secondary" icon="refresh" onClick={refresh} loading={sessionsQuery.isFetching || trustedQuery.isFetching} loadingLabel={t('common.loading')}>
            {t('common.refresh')}
          </Button>
        }
      />
      {quarantined ? <Notice tone="warn" icon="shield-alert">{t('quarantine.body')}</Notice> : null}
      <TabList tabs={tabs} value={activeTab} onChange={setTab} ariaLabel={t('security.tabsLabel')} idBase={idBase} />
      <div key={activeTab} role="tabpanel" id={tabPanelId(idBase, activeTab)} aria-labelledby={tabId(idBase, activeTab)} tabIndex={0} className="sec-panel">
        {activeTab === 'sessions' ? <SessionsPanel /> : activeTab === 'trusted' ? <TrustedPanel /> : <AccountPanel />}
      </div>
    </>
  );
}
