import type { Inventory, Target } from './bridge';

// Remember only the immutable target ID of the last computer used on this desktop.
// Names, grants and certificate state always come from the verified inventory.
const KEY = 'ownmesh.desktop.recentTarget';
const TARGET_ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;

// Wake can deliver both events before the next paint. The online read
// must start after connectivity returns and carry the reconnect signal.
export function watchInventoryResume(refresh: (online: boolean) => void, hide: () => void) {
  let frame: number | undefined;
  const cancel = () => {
    if (frame !== undefined) window.cancelAnimationFrame(frame);
    frame = undefined;
  };
  const onVisibility = () => {
    if (document.hidden) {
      cancel();
      hide();
    } else if (frame === undefined) {
      frame = window.requestAnimationFrame(() => {
        frame = undefined;
        if (!document.hidden) refresh(false);
      });
    }
  };
  const onOnline = () => {
    if (document.hidden) return;
    cancel();
    frame = window.requestAnimationFrame(() => { frame = undefined; });
    refresh(true);
  };
  document.addEventListener('visibilitychange', onVisibility);
  window.addEventListener('online', onOnline);
  return () => {
    cancel();
    document.removeEventListener('visibilitychange', onVisibility);
    window.removeEventListener('online', onOnline);
  };
}

export function readRecentTarget(): string {
  try {
    const value = window.localStorage.getItem(KEY) ?? '';
    return TARGET_ID.test(value) ? value : '';
  } catch {
    return '';
  }
}

export function rememberTarget(targetId: string): void {
  if (!TARGET_ID.test(targetId)) return;
  try {
    window.localStorage.setItem(KEY, targetId);
  } catch {
    // Storage may be unavailable; the user simply chooses again next time.
  }
}

// A target is openable only with a verified, unexpired certificate and a grant for the mode.
export function usable(target: Target, inventory: Inventory, files: boolean) {
  return !target.revoked && !inventory.revoked_targets.includes(target.target_id)
    && target.certificate_valid_now && Date.parse(target.certificate.not_after) > Date.now()
    && (files ? ['read', 'write'].includes(target.grant.files) : ['view', 'control'].includes(target.grant.remote));
}
