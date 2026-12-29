// SPDX-License-Identifier: GPL-3.0-or-later
// Secure storage boundary (docs/design/09 §1.3, §3.6).
//  - Secrets (subscription token, confirmed profile and pointer, pinned trust state,
//    journal locator key, desktop password binding) use the Asset Store with
//    device-first-unlocked accessibility, never synced, never backed up, and are
//    never logged. There is NO plaintext Preferences fallback for secrets.
//  - UI preferences (theme, language, preview flag) are non-secret and live in
//    Preferences.
// The session cookie and CSRF token live in memory only (SessionStore).

import { asset } from '@kit.AssetStoreKit';
import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { util } from '@kit.ArkTS';

const ASSET_NOT_FOUND: number = 24000002;
export const DESKTOP_PREFIX: string = 'desktop.v1.';

export interface SecureStore {
  putSecret(alias: string, value: string): Promise<boolean>;
  getSecret(alias: string): Promise<string | null>;
  removeSecret(alias: string): Promise<boolean>;
}

function encodeUtf8(text: string): Uint8Array {
  const encoder: util.TextEncoder = new util.TextEncoder();
  return encoder.encodeInto(text);
}

function decodeUtf8(bytes: Uint8Array): string {
  const decoder: util.TextDecoder = util.TextDecoder.create('utf-8', { ignoreBOM: true });
  return decoder.decodeToString(bytes);
}

// Asset Store implementation. Alias/secret are encoded as UTF-8 bytes; the asset is
// accessible after first unlock only, requires no separate password, and never syncs.
export class AssetSecureStore implements SecureStore {
  private aliasBytes(alias: string): Uint8Array {
    return encodeUtf8('ownmesh.' + alias);
  }

  async putSecret(alias: string, value: string): Promise<boolean> {
    try {
      const attrs: asset.AssetMap = new Map();
      attrs.set(asset.Tag.ALIAS, this.aliasBytes(alias));
      attrs.set(asset.Tag.SECRET, encodeUtf8(value));
      // Keep the current value until Asset Store commits its replacement.
      attrs.set(asset.Tag.CONFLICT_RESOLUTION, asset.ConflictResolution.OVERWRITE);
      if (alias.startsWith(DESKTOP_PREFIX)) {
        attrs.set(asset.Tag.DATA_LABEL_CRITICAL_1, encodeUtf8(DESKTOP_PREFIX));
      }
      attrs.set(asset.Tag.ACCESSIBILITY, asset.Accessibility.DEVICE_FIRST_UNLOCKED);
      attrs.set(asset.Tag.REQUIRE_PASSWORD_SET, false);
      attrs.set(asset.Tag.AUTH_TYPE, asset.AuthType.NONE);
      attrs.set(asset.Tag.SYNC_TYPE, asset.SyncType.NEVER);
      await asset.add(attrs);
      return true;
    } catch (e) {
      return false;
    }
  }

  // Query only opaque names. Reading the secret itself requires a pinned SSH connection.
  async desktopAliases(): Promise<string[] | null> {
    try {
      const query: asset.AssetMap = new Map();
      query.set(asset.Tag.DATA_LABEL_CRITICAL_1, encodeUtf8(DESKTOP_PREFIX));
      query.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ATTRIBUTES);
      const result = await asset.query(query);
      const aliases: string[] = [];
      for (const item of result) {
        const bytes = item.get(asset.Tag.ALIAS);
        if (bytes instanceof Uint8Array) {
          const key = decodeUtf8(bytes);
          if (key.startsWith('ownmesh.' + DESKTOP_PREFIX)) aliases.push(key.substring('ownmesh.'.length));
        }
      }
      return aliases;
    } catch (e) {
      return (e as BusinessError)?.code === ASSET_NOT_FOUND ? [] : null;
    }
  }

  async getSecret(alias: string): Promise<string | null> {
    try {
      const query: asset.AssetMap = new Map();
      query.set(asset.Tag.ALIAS, this.aliasBytes(alias));
      query.set(asset.Tag.RETURN_TYPE, asset.ReturnType.ALL);
      const result: asset.AssetMap[] = await asset.query(query);
      if (result.length === 0) {
        return null;
      }
      const secret: asset.Value | undefined = result[0].get(asset.Tag.SECRET);
      if (secret === undefined) {
        return null;
      }
      return decodeUtf8(secret as Uint8Array);
    } catch (e) {
      const err = e as BusinessError;
      if (err !== undefined && err !== null && err.code === ASSET_NOT_FOUND) {
        return null;
      }
      return null;
    }
  }

  async removeSecret(alias: string): Promise<boolean> {
    try {
      const query: asset.AssetMap = new Map();
      query.set(asset.Tag.ALIAS, this.aliasBytes(alias));
      await asset.remove(query);
      return true;
    } catch (e) {
      const err = e as BusinessError;
      if (err !== undefined && err !== null && err.code === ASSET_NOT_FOUND) {
        return true;
      }
      return false;
    }
  }
}

// Fallback used only when no UIAbility context exists yet (e.g. early boot checks).
// It never persists secrets, so callers fail closed instead of writing plaintext.
export class UnavailableSecureStore implements SecureStore {
  async putSecret(_alias: string, _value: string): Promise<boolean> {
    return false;
  }

  async getSecret(_alias: string): Promise<string | null> {
    return null;
  }

  async removeSecret(_alias: string): Promise<boolean> {
    return false;
  }
}

// Non-secret UI preferences.
export class UiPreferences {
  private store: preferences.Preferences | null = null;
  private memory: Map<string, string> = new Map();

  async attach(context: common.Context): Promise<boolean> {
    try {
      this.store = await preferences.getPreferences(context, 'ownmesh_ui_prefs');
      return true;
    } catch (e) {
      this.store = null;
      return false;
    }
  }

  getString(key: string, fallback: string): string {
    if (this.memory.has(key)) {
      return this.memory.get(key) as string;
    }
    if (this.store === null) {
      return fallback;
    }
    try {
      const value: preferences.ValueType = this.store.getSync(key, fallback);
      return typeof value === 'string' ? value as string : fallback;
    } catch (e) {
      return fallback;
    }
  }

  async setString(key: string, value: string): Promise<void> {
    this.memory.set(key, value);
    if (this.store === null) {
      return;
    }
    try {
      this.store.putSync(key, value);
      await this.store.flush();
    } catch (e) {
      // Preference persistence is best-effort; UI state stays correct in memory.
    }
  }
}

export const secureStore: AssetSecureStore = new AssetSecureStore();
export const uiPreferences: UiPreferences = new UiPreferences();
