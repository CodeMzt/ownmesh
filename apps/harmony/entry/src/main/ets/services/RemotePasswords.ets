// SPDX-License-Identifier: GPL-3.0-or-later
import { sha256Hex } from '../core/sha256';
import { DESKTOP_PREFIX, secureStore } from './SecureStore';
import { TrustState } from './StoredTrust';
import { VerifiedTarget } from './VerifiedInventory';

// The host agent's SSH user is the target ID (remoteops/dial_ssh.go).
// The SSH public point digest is independent of the administrator's pairing key.
export function desktopAlias(trust: TrustState, target: VerifiedTarget, sshPointDigest: string): string {
  const sshUser = target.target_id;
  if (!trust.instanceId || !trust.origin || !trust.deviceId || !sshUser || !target.ssh_host_fingerprint ||
    !sshPointDigest || (target.grant.remote !== 'control' && target.grant.remote !== 'view')) return '';
  return DESKTOP_PREFIX + sha256Hex(JSON.stringify([trust.instanceId, trust.origin, trust.deviceId,
    target.target_id, sshUser, target.ssh_host_fingerprint, sshPointDigest]));
}

// Serialize modifications so a late save cannot resurrect a forgotten password.
// No secret or list of credentials is mirrored into Preferences.
export class RemotePasswords {
  private pending: Promise<boolean> = Promise.resolve(true);

  async known(alias: string): Promise<boolean> {
    await this.pending;
    const aliases = await secureStore.desktopAliases();
    return aliases !== null && aliases.includes(alias);
  }

  save(alias: string, password: string): Promise<boolean> {
    this.pending = this.pending.then(() => secureStore.putSecret(alias, password));
    return this.pending;
  }

  remove(alias: string): Promise<boolean> {
    this.pending = this.pending.then(() => secureStore.removeSecret(alias));
    return this.pending;
  }

  retain(allowed: Set<string>): Promise<boolean> {
    this.pending = this.pending.then(async (): Promise<boolean> => {
      const aliases = await secureStore.desktopAliases();
      if (aliases === null) return false;
      let ok = true;
      for (const alias of aliases) {
        if (!allowed.has(alias) && !(await secureStore.removeSecret(alias))) ok = false;
      }
      return ok;
    });
    return this.pending;
  }
}
