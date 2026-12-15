// SPDX-License-Identifier: GPL-3.0-or-later
// Only staged into the standalone diagnostic HAP's VPN extension.
import type { MobileProfile } from '../core/mobileProfile';

export type NativeCheck = (raw: string) => boolean;
export type LoadCheck = () => Promise<NativeCheck>;

export async function checkLocalProfile(profile: MobileProfile, load: LoadCheck): Promise<boolean> {
  // The sole packaged sample is a public, final, overlay-only profile.
  if (!profile.ok || profile.phase !== 'final' || profile.egressAvailable ||
      profile.kernelJson.length === 0 || profile.kernelJson.length > 262144) return false;
  try {
    const check = await load();
    return check(profile.kernelJson) === true;
  } catch (_) {
    return false;
  }
}
