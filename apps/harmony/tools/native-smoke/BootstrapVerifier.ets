// SPDX-License-Identifier: GPL-3.0-or-later
// Compiled only in the isolated verification HAP. No remote-engine capability.
import native from 'libownmeshremote.so';
import { BootstrapVerifier } from '../core/locatorTrust';

class NativeBootstrap implements BootstrapVerifier {
  engineVersion(): string | null {
    return native.engineVersion();
  }

  trustVerifyBundle(raw: string, locatorFingerprint: string, nowMs: number): string | null {
    return native.trustVerifyBundle(raw, locatorFingerprint, nowMs);
  }
}

export function getBootstrapVerifier(): BootstrapVerifier | null {
  return new NativeBootstrap();
}
