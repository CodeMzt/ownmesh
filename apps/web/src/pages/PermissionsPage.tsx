import { useCallback, useEffect, useMemo, useState } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import { invalidateAccessQueries, useAccessQuery, useDevicesQuery, useRestoreStatusQuery } from '@/api/queries';
import type { AccessRule, FilesPermission, NormalizedDevice, RemotePermission } from '@/api/types';
import { DeviceGlyph } from '@/components/DeviceGlyph';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Badge, StatusPill } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { SelectField, Switch } from '@/components/ui/Field';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { SkeletonRows } from '@/components/ui/Skeleton';
import { EmptyState, ErrorState } from '@/components/ui/States';
import { kindLabelKey } from '@/components/BundlePanel';
import { useI18n } from '@/i18n';
import {
  clipboardEnabled,
  draftFromRule,
  draftsEqual,
  eligibleSources,
  eligibleTargets,
  findRule,
  isAllDeny,
  normalizeDraft,
  sameDevice,
  setClipboard,
  setFiles,
  setRemote,
  type PermissionDraft,
} from '@/features/permissions/logic';
import { PageHeader } from '@/app/layout/PageHeader';
import { useRouter, useSearchParams } from '@/app/router';
import { useRuntime, useStepUpRunner, useToasts } from '@/app/providers/runtime';
import { isStepUpCancelled } from '@/stores/stepUp';
import { Link } from '@/app/router';
import './permissions.css';

function remoteLabelKey(remote: string): string {
  if (remote === 'control') return 'permissions.canControl';
  if (remote === 'view') return 'permissions.viewOnly';
  return 'permissions.deny';
}

function filesLabelKey(files: string): string {
  if (files === 'write') return 'permissions.readWrite';
  if (files === 'read') return 'permissions.readOnly';
  return 'permissions.deny';
}

function deviceLabel(device: NormalizedDevice): string {
  return device.title && device.title !== device.name ? `${device.title} (${device.name})` : device.name;
}

function RuleBadges({ rule }: { rule: AccessRule }) {
  const { t } = useI18n();
  return (
    <span className="perm-rule__badges">
      <Badge tone={rule.remote === 'deny' ? 'neutral' : 'info'}>
        {t('permissions.remoteDesktop')}: {t(remoteLabelKey(rule.remote))}
      </Badge>
      <Badge tone={rule.files === 'deny' ? 'neutral' : 'ok'}>
        {t('permissions.files')}: {t(filesLabelKey(rule.files))}
      </Badge>
      {rule.clipboard && rule.remote === 'control' ? <Badge tone="accent">{t('permissions.clipboardSharing')}</Badge> : null}
    </span>
  );
}

export default function PermissionsPage() {
  const { t } = useI18n();
  const { navigate } = useRouter();
  const params = useSearchParams();
  const { api, queryClient } = useRuntime();
  const stepUp = useStepUpRunner();
  const toasts = useToasts();
  const accessQuery = useAccessQuery();
  const devicesQuery = useDevicesQuery();
  const restore = useRestoreStatusQuery();
  const quarantined = restore.data?.quarantined === true;

  const devices = useMemo(() => devicesQuery.data?.devices ?? [], [devicesQuery.data]);
  const rules = useMemo(() => accessQuery.data?.rules ?? [], [accessQuery.data]);
  const sources = useMemo(() => eligibleSources(devices), [devices]);
  const targets = useMemo(() => eligibleTargets(devices), [devices]);

  const sourceParam = params.get('source');
  const targetParam = params.get('target');
  const source = sources.find((d) => d.name === sourceParam || d.id === sourceParam) ?? null;
  const target = targets.find((d) => d.name === targetParam || d.id === targetParam) ?? null;

  const [draft, setDraft] = useState<PermissionDraft | null>(null);
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);
  const [pendingSelect, setPendingSelect] = useState<{ sourceName: string; targetName: string } | null>(null);
  const [removeRule, setRemoveRule] = useState<AccessRule | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [removeError, setRemoveError] = useState<string | null>(null);

  const loaded = !devicesQuery.isLoading && !accessQuery.isLoading;
  const fatalError = !devicesQuery.data && !accessQuery.data && (devicesQuery.isError || accessQuery.isError);

  const goPair = useCallback(
    (sourceName: string, targetName: string, replace = false) => {
      const next = new URLSearchParams(params.toString());
      next.set('source', sourceName);
      next.set('target', targetName);
      navigate(`/permissions?${next.toString()}`, { replace });
    },
    [navigate, params],
  );

  // Default / repair selection: pick the first eligible source and a different eligible target.
  useEffect(() => {
    if (!loaded) return;
    const validSource = source !== null;
    const validTarget = target !== null && source !== null && !sameDevice(source, target);
    if (validSource && validTarget) return;
    const defaultSource = source ?? sources.find((d) => eligibleTargets(devices).some((tg) => !sameDevice(tg, d))) ?? sources[0];
    if (!defaultSource) return;
    const preferredTarget =
      target !== null && !sameDevice(defaultSource, target)
        ? target
        : targets.find((tg) => !sameDevice(tg, defaultSource)) ?? null;
    if (!preferredTarget) return;
    goPair(defaultSource.name, preferredTarget.name, true);
  }, [loaded, source, target, sources, targets, devices, goPair]);

  // A pair change discards any unpushed draft and transient errors.
  useEffect(() => {
    setDraft(null);
    setErrorKey(null);
    setConflict(false);
  }, [source?.name, target?.name]);

  const savedRule = findRule(rules, source, target);
  const savedDraft = normalizeDraft(draftFromRule(savedRule));
  const effective = normalizeDraft(draft ?? savedDraft);
  const dirty = draft !== null && !draftsEqual(draft, savedDraft);
  const samePair = sameDevice(source, target);
  const pairReady = source !== null && target !== null && !samePair;
  const targetChoices = targets.filter((tg) => !source || !sameDevice(tg, source));
  const targetLocked = dirty || busy;

  const updateDraft = (next: PermissionDraft) => {
    setDraft(normalizeDraft(next));
    setErrorKey(null);
    setConflict(false);
  };

  const requestPair = (sourceName: string, targetName: string) => {
    if (!sourceName || !targetName) return;
    if (sourceName === source?.name && targetName === target?.name) return;
    if (dirty) {
      setPendingSelect({ sourceName, targetName });
      return;
    }
    goPair(sourceName, targetName);
  };

  const onSourceChange = (name: string) => {
    const nextSource = sources.find((d) => d.name === name);
    if (!nextSource) return;
    let nextTarget = target;
    if (!nextTarget || sameDevice(nextTarget, nextSource)) {
      nextTarget = targets.find((tg) => !sameDevice(tg, nextSource)) ?? null;
    }
    if (!nextTarget) return;
    requestPair(nextSource.name, nextTarget.name);
  };

  const onTargetChange = (name: string) => {
    if (!source) return;
    if (name === source.name) {
      setErrorKey('permissions.sameDevice');
      return;
    }
    requestPair(source.name, name);
  };

  const save = async () => {
    if (!pairReady || !dirty || busy || quarantined || !source || !target) return;
    const rule = normalizeDraft(effective);
    const remove = isAllDeny(rule);
    setBusy(true);
    setErrorKey(null);
    setConflict(false);
    try {
      await stepUp.run(() =>
        remove
          ? api.access.deleteRule(source.name, target.name)
          : api.access.putRule(source.name, target.name, { remote: rule.remote, files: rule.files, clipboard: rule.clipboard }),
      );
      invalidateAccessQueries(queryClient);
      setDraft(null);
      toasts.success(remove ? 'permissions.removed' : 'permissions.saved');
    } catch (error) {
      if (isStepUpCancelled(error)) return;
      if (isApiError(error) && (error.status === 409 || error.status === 412 || error.code === 'permission_conflict')) {
        setConflict(true);
        void accessQuery.refetch();
        void devicesQuery.refetch();
      } else {
        setErrorKey(errorMessageKey(error));
      }
    } finally {
      setBusy(false);
    }
  };

  const confirmRemove = async () => {
    if (!removeRule || removeBusy) return;
    setRemoveBusy(true);
    setRemoveError(null);
    const rule = removeRule;
    try {
      await stepUp.run(() => api.access.deleteRule(rule.source, rule.target));
      invalidateAccessQueries(queryClient);
      toasts.success('permissions.removed');
      if (savedRule && rule.source === savedRule.source && rule.target === savedRule.target) setDraft(null);
      setRemoveRule(null);
    } catch (error) {
      if (isStepUpCancelled(error)) return;
      setRemoveError(errorMessageKey(error));
    } finally {
      setRemoveBusy(false);
    }
  };

  const editRule = (rule: AccessRule) => {
    const from = sources.find((d) => d.name === rule.source || d.id === rule.sourceId || d.title === rule.source);
    const to = targets.find((d) => d.name === rule.target || d.id === rule.targetId || d.title === rule.target);
    if (!from || !to || sameDevice(from, to)) return;
    requestPair(from.name, to.name);
  };

  const remoteOptions: ReadonlyArray<{ value: RemotePermission; label: string }> = [
    { value: 'deny', label: t('permissions.deny') },
    { value: 'view', label: t('permissions.viewOnly') },
    { value: 'control', label: t('permissions.canControl') },
  ];
  const filesOptions: ReadonlyArray<{ value: FilesPermission; label: string }> = [
    { value: 'deny', label: t('permissions.deny') },
    { value: 'read', label: t('permissions.readOnly') },
    { value: 'write', label: t('permissions.readWrite') },
  ];
  const clipboardAllowed = clipboardEnabled(effective.remote);

  return (
    <>
      <PageHeader
        title={t('permissions.title')}
        subtitle={t('permissions.subtitle')}
        actions={
          <Button
            variant="secondary"
            icon="refresh"
            onClick={() => {
              void accessQuery.refetch();
              void devicesQuery.refetch();
            }}
            loading={(accessQuery.isFetching || devicesQuery.isFetching) && loaded}
            loadingLabel={t('common.loading')}
          >
            {t('common.refresh')}
          </Button>
        }
      />

      {fatalError ? (
        <ErrorState
          error={devicesQuery.error ?? accessQuery.error}
          onRetry={() => {
            void accessQuery.refetch();
            void devicesQuery.refetch();
          }}
        />
      ) : !loaded ? (
        <div className="om-card">
          <SkeletonRows rows={5} label={t('common.loading')} />
        </div>
      ) : sources.length === 0 || targets.length === 0 || targetChoices.length === 0 ? (
        <div className="om-card">
          <EmptyState
            icon="shield-check"
            title={sources.length === 0 ? t('permissions.noEligibleSource') : t('permissions.noEligibleTarget')}
            body={t('permissions.emptyBody')}
            action={
              <Link to="/devices" className="om-btn om-btn--primary">
                <Icon name="monitor" size={16} />
                <span className="om-btn__label">{t('overview.quickDevices')}</span>
              </Link>
            }
          />
        </div>
      ) : (
        <>
          {quarantined ? (
            <Notice tone="warn" icon="shield-alert">
              {t('permissions.quarantineDisabled')}
            </Notice>
          ) : null}
          {accessQuery.isError ? (
            <Notice tone="warn" live action={<Button size="sm" icon="refresh" onClick={() => void accessQuery.refetch()}>{t('common.retry')}</Button>}>
              {t(errorMessageKey(accessQuery.error))}
            </Notice>
          ) : null}

          <div className="perm-layout">
            <section className="om-card perm-editor" aria-labelledby="perm-rule-title">
              <div className="om-card__head">
                <div>
                  <h2 id="perm-rule-title" className="om-card__title">
                    {t('permissions.ruleTitle')}
                  </h2>
                  <p className="om-card__subtitle">
                    {pairReady && source && target
                      ? t('permissions.ruleSubtitle', { source: deviceLabel(source), target: deviceLabel(target) })
                      : t('permissions.noPairTitle')}
                  </p>
                </div>
                {dirty ? (
                  <StatusPill tone="warn" dot="solid">
                    {t('permissions.dirty')}
                  </StatusPill>
                ) : (
                  <StatusPill tone={savedRule ? 'ok' : 'neutral'} dot={savedRule ? 'solid' : 'hollow'}>
                    {savedRule ? t('permissions.savedState') : t('permissions.deny')}
                  </StatusPill>
                )}
              </div>

              <div className="perm-pickers">
                <SelectField
                  label={t('permissions.source')}
                  hint={t('permissions.sourceHint')}
                  value={source?.name ?? ''}
                  onChange={(event) => onSourceChange(event.target.value)}
                  disabled={targetLocked}
                >
                  {sources.map((device) => (
                    <option key={device.id} value={device.name}>
                      {deviceLabel(device)}
                    </option>
                  ))}
                </SelectField>
                <div className="perm-arrow" aria-hidden="true">
                  <Icon name="arrow-right" size={18} />
                </div>
                <SelectField
                  label={t('permissions.target')}
                  hint={t('permissions.targetHint')}
                  value={target && !sameDevice(source, target) ? target.name : ''}
                  onChange={(event) => onTargetChange(event.target.value)}
                  disabled={targetLocked}
                >
                  {!target || sameDevice(source, target) ? <option value="">{t('permissions.pickTarget')}</option> : null}
                  {targetChoices.map((device) => (
                    <option key={device.id} value={device.name}>
                      {deviceLabel(device)}
                    </option>
                  ))}
                </SelectField>
              </div>
              {dirty ? (
                <p className="perm-locked-hint">
                  <Icon name="lock" size={13} /> {t('permissions.lockedWhileDirty')}
                </p>
              ) : null}

              {!pairReady ? (
                <div className="perm-pair-empty">
                  <EmptyState icon="shield-check" title={t('permissions.noPairTitle')} body={samePair ? t('permissions.sameDevice') : t('permissions.noPairBody')} />
                </div>
              ) : (
                <>
                  {source && target ? (
                    <div className="perm-pair-summary">
                      <span className="perm-pair-part">
                        <DeviceGlyph kind={source.kind} status={source.status} online={source.online} size="sm" />
                        <span className="perm-pair-name om-truncate">{source.title}</span>
                        <span className="om-tertiary">{t(kindLabelKey(source.kind))}</span>
                      </span>
                      <Icon name="arrow-right" size={16} className="om-tertiary" />
                      <span className="perm-pair-part">
                        <DeviceGlyph kind={target.kind} status={target.status} online={target.online} size="sm" />
                        <span className="perm-pair-name om-truncate">{target.title}</span>
                        <span className="om-tertiary">{t(kindLabelKey(target.kind))}</span>
                      </span>
                    </div>
                  ) : null}

                  <div className="perm-controls">
                    <div className="perm-control">
                      <div className="perm-control__head">
                        <span className="perm-control__label">{t('permissions.remoteDesktop')}</span>
                        <span className="perm-control__hint">{t('permissions.remoteDesktopHint')}</span>
                      </div>
                      <SegmentedControl
                        ariaLabel={t('permissions.remoteDesktop')}
                        value={effective.remote}
                        onChange={(value) => updateDraft(setRemote(effective, value))}
                        options={remoteOptions.map((o) => ({ value: o.value, label: o.label, disabled: busy }))}
                      />
                    </div>

                    <div className="perm-control">
                      <div className="perm-control__head">
                        <span className="perm-control__label">{t('permissions.files')}</span>
                      </div>
                      <SegmentedControl
                        ariaLabel={t('permissions.files')}
                        value={effective.files}
                        onChange={(value) => updateDraft(setFiles(effective, value))}
                        options={filesOptions.map((o) => ({ value: o.value, label: o.label, disabled: busy }))}
                      />
                    </div>

                    <div className="perm-control perm-control--switch">
                      <Switch
                        checked={effective.clipboard && clipboardAllowed}
                        onChange={(checked) => updateDraft(setClipboard(effective, checked))}
                        disabled={!clipboardAllowed || busy}
                        label={t('permissions.clipboardSharing')}
                        description={clipboardAllowed ? t('permissions.clipboardHint') : t('permissions.clipboardHint')}
                      />
                    </div>
                    <p className="perm-deny-hint">{t('permissions.denyHint')}</p>
                  </div>
                </>
              )}

              {conflict ? (
                <Notice tone="warn" live>
                  {t('permissions.conflict')}
                </Notice>
              ) : null}
              {errorKey ? (
                <Notice tone="danger" live>
                  <span data-testid="perm-error">{t(errorKey)}</span>
                </Notice>
              ) : null}

              <div className="perm-editor__foot">
                <span className="perm-editor__status">
                  {dirty ? t('permissions.dirty') : savedRule ? t('permissions.savedState') : t('permissions.defaultDeny')}
                </span>
                <div className="perm-editor__actions">
                  <Button variant="secondary" onClick={() => setDraft(null)} disabled={!dirty || busy}>
                    {t('permissions.discard')}
                  </Button>
                  <Button
                    variant="primary"
                    icon="check"
                    onClick={() => void save()}
                    disabled={!dirty || !pairReady || busy || quarantined || samePair}
                    loading={busy}
                    loadingLabel={t('common.working')}
                    title={quarantined ? t('quarantine.actionDisabled') : undefined}
                    data-testid="perm-save"
                  >
                    {t('permissions.save')}
                  </Button>
                </div>
              </div>
              <p className="perm-fresh-hint">
                <Icon name="lock" size={13} /> {t('permissions.freshHint')}
              </p>
              {accessQuery.data?.policyRevision !== null && accessQuery.data?.policyRevision !== undefined ? (
                <p className="perm-policy-rev">{t('permissions.policyRevision', { revision: String(accessQuery.data.policyRevision) })}</p>
              ) : null}
            </section>

            <section className="om-card perm-list" aria-labelledby="perm-list-title">
              <div className="om-card__head">
                <div>
                  <h2 id="perm-list-title" className="om-card__title">
                    {t('permissions.existingTitle')}
                  </h2>
                  <p className="om-card__subtitle">{t('permissions.existingCount', { count: rules.length })}</p>
                </div>
              </div>
              {rules.length === 0 ? (
                <EmptyState icon="shield-check" title={t('permissions.emptyTitle')} body={t('permissions.emptyBody')} />
              ) : (
                <ul className="perm-rules">
                  {rules.map((rule) => {
                    const isCurrent = savedRule !== null && rule.source === savedRule.source && rule.target === savedRule.target;
                    const editable = sources.some((d) => d.name === rule.source || d.id === rule.sourceId || d.title === rule.source) &&
                      targets.some((d) => d.name === rule.target || d.id === rule.targetId || d.title === rule.target);
                    return (
                      <li key={`${rule.source}->${rule.target}`} className={['perm-rule', isCurrent ? 'is-current' : ''].filter(Boolean).join(' ')}>
                        <div className="perm-rule__head">
                          <p className="perm-rule__pair">
                            <span className="perm-rule__name om-truncate">{rule.source}</span>
                            <Icon name="arrow-right" size={14} className="om-tertiary" />
                            <span className="perm-rule__name om-truncate">{rule.target}</span>
                          </p>
                          <div className="perm-rule__actions">
                            <Button
                              variant="ghost"
                              size="sm"
                              icon="pencil"
                              onClick={() => editRule(rule)}
                              disabled={!editable || busy || removeBusy}
                              title={!editable ? t('common.notAvailable') : undefined}
                            >
                              {t('permissions.editRule')}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              icon="trash"
                              onClick={() => {
                                setRemoveError(null);
                                setRemoveRule(rule);
                              }}
                              disabled={busy || removeBusy || quarantined}
                              title={quarantined ? t('quarantine.actionDisabled') : undefined}
                            >
                              {t('permissions.removeRule')}
                            </Button>
                          </div>
                        </div>
                        <RuleBadges rule={rule} />
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          </div>
        </>
      )}

      <ConfirmDialog
        open={pendingSelect !== null}
        onCancel={() => setPendingSelect(null)}
        onConfirm={() => {
          if (!pendingSelect) return;
          const next = pendingSelect;
          setPendingSelect(null);
          setDraft(null);
          goPair(next.sourceName, next.targetName);
        }}
        tone="danger"
        title={t('permissions.discardTitle')}
        body={t('permissions.discardBody')}
        confirmLabel={t('permissions.discardAction')}
      />

      <ConfirmDialog
        open={removeRule !== null}
        onCancel={() => {
          if (!removeBusy) setRemoveRule(null);
        }}
        onConfirm={() => void confirmRemove()}
        busy={removeBusy}
        tone="danger"
        title={t('permissions.removeTitle')}
        body={removeRule ? t('permissions.removeBody', { source: removeRule.source, target: removeRule.target }) : undefined}
        confirmLabel={t('permissions.removeRule')}
      >
        {removeError ? (
          <Notice tone="danger" live>
            {t(removeError)}
          </Notice>
        ) : null}
      </ConfirmDialog>
    </>
  );
}
