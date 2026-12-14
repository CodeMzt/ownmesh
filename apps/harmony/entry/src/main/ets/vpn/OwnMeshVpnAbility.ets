// SPDX-License-Identifier: GPL-3.0-or-later
// VPN extension entry point. The sing-box kernel is NOT linked in this build, so the
// extension fails closed: it never creates a TUN device and never reports connected.
// The UI talks to this extension only through VpnController (start/stop Want +
// snapshot/lock contract); the UI process never loads the kernel library.
import { VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';

export default class OwnMeshVpnAbility extends VpnExtensionAbility {
  onCreate(_want: Want): void {
    // Fail closed: the sing-box kernel is not linked in this build.
  }

  onDestroy(): void {
  }
}
