// Pure permission-combination logic (02 §7.3, 07 §3.4):
// remote ∈ {deny, view, control}; files ∈ {deny, read, write}; clipboard is a boolean that
// is allowed ONLY while remote === 'control'. Moving remote away from control forces
// clipboard off; omitting clipboard never upgrades remote.
import type { AccessRule, FilesPermission, NormalizedDevice, RemotePermission } from '@/api/types';

export interface PermissionDraft {
  remote: RemotePermission;
  files: FilesPermission;
  clipboard: boolean;
}

export const EMPTY_DRAFT: PermissionDraft = { remote: 'deny', files: 'deny', clipboard: false };

export function normalizeRemote(value: unknown): RemotePermission {
  return value === 'view' || value === 'control' ? value : 'deny';
}

export function normalizeFiles(value: unknown): FilesPermission {
  return value === 'read' || value === 'write' ? value : 'deny';
}

/** Normalizes any draft so clipboard can never be true unless remote === 'control'. */
export function normalizeDraft(input: Partial<PermissionDraft> | null | undefined): PermissionDraft {
  const remote = normalizeRemote(input?.remote);
  return {
    remote,
    files: normalizeFiles(input?.files),
    clipboard: remote === 'control' ? input?.clipboard === true : false,
  };
}

export function clipboardEnabled(remote: RemotePermission): boolean {
  return remote === 'control';
}

export function setRemote(draft: PermissionDraft, remote: RemotePermission): PermissionDraft {
  const normalized = normalizeDraft({ ...draft, remote });
  // Leaving "control" always clears clipboard (never retained silently).
  if (remote !== 'control') normalized.clipboard = false;
  return normalized;
}

export function setFiles(draft: PermissionDraft, files: FilesPermission): PermissionDraft {
  return normalizeDraft({ ...draft, files });
}

export function setClipboard(draft: PermissionDraft, clipboard: boolean): PermissionDraft {
  if (!clipboardEnabled(draft.remote)) return { ...draft, clipboard: false };
  return { ...draft, clipboard };
}

export function isAllDeny(draft: PermissionDraft): boolean {
  const d = normalizeDraft(draft);
  return d.remote === 'deny' && d.files === 'deny' && !d.clipboard;
}

export function draftsEqual(a: PermissionDraft, b: PermissionDraft): boolean {
  const x = normalizeDraft(a);
  const y = normalizeDraft(b);
  return x.remote === y.remote && x.files === y.files && x.clipboard === y.clipboard;
}

export function draftFromRule(rule: AccessRule | null | undefined): PermissionDraft {
  if (!rule) return { ...EMPTY_DRAFT };
  return normalizeDraft({
    remote: normalizeRemote(rule.remote),
    files: normalizeFiles(rule.files),
    clipboard: rule.clipboard === true,
  });
}

export function eligibleSources(devices: NormalizedDevice[]): NormalizedDevice[] {
  return devices.filter((d) => d.status === 'active' && d.sourceEligible && (d.kind === 'client' || d.kind === 'target'));
}

export function eligibleTargets(devices: NormalizedDevice[]): NormalizedDevice[] {
  return devices.filter((d) => d.status === 'active' && d.targetEligible && (d.kind === 'client' || d.kind === 'target'));
}

export function sameDevice(a: NormalizedDevice | null | undefined, b: NormalizedDevice | null | undefined): boolean {
  if (!a || !b) return false;
  return a.id === b.id || a.name === b.name;
}

/** Display titles are user-editable and need not uniquely identify a device. */
export function matchesParty(device: NormalizedDevice, id: string | null, name: string): boolean {
  return id ? device.id === id : device.name === name || device.id === name;
}

/** Finds the saved rule for a directional pair (source → target) by id or name. */
export function findRule(rules: AccessRule[], source: NormalizedDevice | null, target: NormalizedDevice | null): AccessRule | null {
  if (!source || !target) return null;
  return (
    rules.find((rule) =>
      matchesParty(source, rule.sourceId, rule.source) && matchesParty(target, rule.targetId, rule.target),
    ) ?? null
  );
}
