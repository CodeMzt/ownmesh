// SPDX-License-Identifier: GPL-3.0-or-later
// Diagnostic build only. Never take profile data from a Want or create a VPN.
import { VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { prepareMobileProfile } from '../core/mobileProfile';
import { checkLocalProfile, NativeCheck } from './kernelCheck';
import { PUBLIC_BINDING, PUBLIC_PROFILE, ADOPTED } from './publicCase';

async function loadCheck(): Promise<NativeCheck> {
  const bridge = await import('libownmeshcheck_napi.so');
  return (input: string): boolean => bridge.checkConfig(input);
}

export default class OwnMeshVpnAbility extends VpnExtensionAbility {
  onCreate(_want: Want): void {
    this.diagnose().then((ok: boolean) => {
      if (ok) hilog.info(0, 'OwnMeshCheck', 'Offline configuration accepted');
      else hilog.warn(0, 'OwnMeshCheck', 'Offline configuration not confirmed');
    });
  }

  private async diagnose(): Promise<boolean> {
    try {
      const profile = prepareMobileProfile(
        PUBLIC_PROFILE, PUBLIC_BINDING, 'final', this.context.filesDir, [ADOPTED],
      );
      return await checkLocalProfile(profile, loadCheck);
    } catch (_) {
      return false;
    }
  }

  onDestroy(): void {}
}
