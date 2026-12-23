// SPDX-License-Identifier: GPL-3.0-or-later
// Trust state and signature-verification boundary (docs/design/09 §1.3, §2.3, §3.6).
// Pinned trust anchors, the subscription token, and the rendered-profile pointer are
// stored in the Asset Store (device-first-unlocked, never synced). Cryptographic
// verification of the bootstrap bundle signature and signed inventory is delegated
// to packages/remote-go/internal/trust through the native bridge; when that module
// is not linked, verification fails closed and nothing is stored.
// PreviewTrustVerifier is a synthetic design-review stand-in used only while
// Preview data is enabled; it reports preview=true and is labelled in the UI.

import { BootstrapBundleView, BundleValidation, LocatorBinding } from '../core/bundleRules';
import { verifyLocatorTrust } from '../core/locatorTrust';
import { getBootstrapVerifier } from './BootstrapVerifier';
import { SecureStore, secureStore } from './SecureStore';
import { ThemeMode } from './ThemeService';
import { LanguageMode } from './I18n';
import { StoredTrust } from './StoredTrust';

export interface TrustVerdict {
  ok: boolean;
  code: string;
  signerKid: string;
  preview: boolean;
}

// Preview-only stand-in for design review. It performs no cryptography and the UI
// marks every state that depends on it as Preview/simulated.
class PreviewTrustVerifier {
  verifyBundle(validation: BundleValidation, view: BootstrapBundleView): TrustVerdict {
    for (let i = 0; i < view.authorityKeys.length; i++) {
      const status = view.authorityKeys[i].status;
      if (status === 'active' || status === 'retiring') {
        return { ok: true, code: 'preview_simulated', signerKid: view.authorityKeys[i].kid, preview: true };
      }
    }
    return { ok: false, code: 'no_signing_authority', signerKid: '', preview: true };
  }
}

const previewVerifier: PreviewTrustVerifier = new PreviewTrustVerifier();

export class TrustService extends StoredTrust {
  constructor(store: SecureStore) {
    super(store);
  }

  verifyBundleForMode(validation: BundleValidation, previewMode: boolean,
    locator: LocatorBinding | null = null, existingTrust: boolean = false): TrustVerdict {
    if (previewMode) {
      if (!validation.ok || validation.bundle === null) {
        return { ok: false, code: 'bootstrap_invalid', signerKid: '', preview: true };
      }
      return previewVerifier.verifyBundle(validation, validation.bundle);
    }
    return verifyLocatorTrust(getBootstrapVerifier(), validation, locator, Date.now(), existingTrust);
  }
}

export const trustService: TrustService = new TrustService(secureStore);

// UI preference holders used by the store.
export interface UiPreferenceSnapshot {
  themeMode: ThemeMode;
  languageMode: LanguageMode;
  previewMode: boolean;
}

export function parsePreviewFlag(value: string): boolean {
  return value === 'on';
}
