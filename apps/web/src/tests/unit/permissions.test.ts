import { describe, expect, it } from 'vitest';
import type { AccessRule, NormalizedDevice } from '@/api/types';
import type { PermissionDraft } from '@/features/permissions/logic';
import {
  clipboardEnabled,
  draftFromRule,
  draftsEqual,
  eligibleSources,
  eligibleTargets,
  EMPTY_DRAFT,
  findRule,
  isAllDeny,
  normalizeDraft,
  sameDevice,
  setClipboard,
  setFiles,
  setRemote,
} from '@/features/permissions/logic';

function device(partial: Partial<NormalizedDevice> & { id: string; name: string }): NormalizedDevice {
  return {
    kind: 'client',
    platform: 'linux',
    status: 'active',
    title: partial.name,
    model: null,
    online: true,
    addresses: [],
    lastSeen: null,
    egress: null,
    egressPref: null,
    egressUsage: null,
    manageable: true,
    sourceEligible: true,
    targetEligible: false,
    canChangeEgress: false,
    access: null,
    sshFingerprint: null,
    target: null,
    createdAt: null,
    raw: {},
    ...partial,
  };
}

describe('permission combination + clipboard linkage (02 §7.3, 07 §3.4)', () => {
  it('normalizes unknown values to deny and clipboard to false', () => {
    expect(normalizeDraft(undefined)).toEqual(EMPTY_DRAFT);
    expect(normalizeDraft({ remote: 'bogus' as never, files: 'exec' as never, clipboard: true })).toEqual({ remote: 'deny', files: 'deny', clipboard: false });
    expect(normalizeDraft({ remote: 'view', files: 'read', clipboard: true })).toEqual({ remote: 'view', files: 'read', clipboard: false });
    expect(normalizeDraft({ remote: 'control', files: 'write', clipboard: true })).toEqual({ remote: 'control', files: 'write', clipboard: true });
  });

  it('allows clipboard only while remote === control', () => {
    expect(clipboardEnabled('deny')).toBe(false);
    expect(clipboardEnabled('view')).toBe(false);
    expect(clipboardEnabled('control')).toBe(true);
  });

  it('forces clipboard off when remote leaves control, and never auto-enables it', () => {
    let draft: PermissionDraft = { remote: 'control', files: 'write', clipboard: true };
    draft = setRemote(draft, 'view');
    expect(draft).toEqual({ remote: 'view', files: 'write', clipboard: false });
    draft = setRemote(draft, 'deny');
    expect(draft.clipboard).toBe(false);
    draft = setRemote(draft, 'control');
    expect(draft).toEqual({ remote: 'control', files: 'write', clipboard: false });
    expect(setClipboard(draft, true)).toEqual({ remote: 'control', files: 'write', clipboard: true });
    const notControl = { remote: 'view' as const, files: 'deny' as const, clipboard: false };
    expect(setClipboard(notControl, true).clipboard).toBe(false);
    expect(setClipboard(EMPTY_DRAFT, true)).toEqual(EMPTY_DRAFT);
  });

  it('keeps files independent of remote and detects deny-all', () => {
    const draft = setFiles(setRemote(EMPTY_DRAFT, 'view'), 'read');
    expect(draft).toEqual({ remote: 'view', files: 'read', clipboard: false });
    expect(isAllDeny(draft)).toBe(false);
    expect(isAllDeny(setRemote(setFiles(draft, 'deny'), 'deny'))).toBe(true);
    expect(isAllDeny({ remote: 'deny', files: 'deny', clipboard: true })).toBe(true);
  });

  it('compares drafts after normalization and derives drafts from rules safely', () => {
    expect(draftsEqual({ remote: 'control', files: 'read', clipboard: true }, { remote: 'control', files: 'read', clipboard: true })).toBe(true);
    expect(draftsEqual({ remote: 'view', files: 'read', clipboard: true }, { remote: 'view', files: 'read', clipboard: false })).toBe(true);
    expect(draftsEqual({ remote: 'view', files: 'read', clipboard: false }, { remote: 'control', files: 'read', clipboard: false })).toBe(false);
    expect(draftFromRule(null)).toEqual(EMPTY_DRAFT);
    // A legacy/corrupt rule with clipboard + view is normalized to clipboard=false.
    expect(draftFromRule({ source: 'a', target: 'b', sourceId: null, targetId: null, remote: 'view', files: 'write', clipboard: true })).toEqual({
      remote: 'view',
      files: 'write',
      clipboard: false,
    });
  });
});

describe('permission eligibility + rule lookup', () => {
  const laptop = device({ id: 'd1', name: 'laptop', title: 'Studio laptop', sourceEligible: true, targetEligible: false });
  const dual = device({ id: 'd2', name: 'dual', kind: 'target', sourceEligible: true, targetEligible: true });
  const proxy = device({ id: 'd3', name: 'proxy', kind: 'proxy_only', sourceEligible: false, targetEligible: false });
  const infra = device({ id: 'd4', name: 'infra', kind: 'infrastructure', sourceEligible: true, targetEligible: true });
  const pending = device({ id: 'd5', name: 'pending', status: 'pending', sourceEligible: true, targetEligible: false });
  const disabled = device({ id: 'd6', name: 'disabled', status: 'disabled', sourceEligible: true, targetEligible: true });
  const devices = [laptop, dual, proxy, infra, pending, disabled];

  it('source picker: active client/target only (dual-role included)', () => {
    expect(eligibleSources(devices).map((d) => d.name)).toEqual(['laptop', 'dual']);
  });

  it('target picker: active targets-row devices of kind client/target (dual-role included, infra excluded)', () => {
    expect(eligibleTargets(devices).map((d) => d.name)).toEqual(['dual']);
    expect(eligibleTargets([...devices, device({ id: 'd7', name: 'client-host', targetEligible: true })]).map((d) => d.name)).toEqual(['dual', 'client-host']);
  });

  it('never treats a device as its own pair', () => {
    expect(sameDevice(dual, dual)).toBe(true);
    expect(sameDevice(laptop, dual)).toBe(false);
    expect(sameDevice(null, dual)).toBe(false);
  });

  it('finds rules directionally by id or name (source → target is not symmetric)', () => {
    const rules: AccessRule[] = [
      { source: 'laptop', target: 'dual', sourceId: 'd1', targetId: 'd2', remote: 'control', files: 'write', clipboard: true },
    ];
    expect(findRule(rules, laptop, dual)?.remote).toBe('control');
    expect(findRule(rules, dual, laptop)).toBeNull();
    expect(findRule(rules, device({ id: 'd1', name: 'renamed' }), dual)?.remote).toBe('control');
    expect(findRule([], laptop, dual)).toBeNull();
    const other = device({ id: 'd8', name: 'tablet', title: 'laptop' });
    expect(findRule(rules, other, dual)).toBeNull();
    expect(findRule([{ ...rules[0], sourceId: null }], other, dual)).toBeNull();
  });
});
