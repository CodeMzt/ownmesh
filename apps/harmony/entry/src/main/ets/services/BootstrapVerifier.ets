// SPDX-License-Identifier: GPL-3.0-or-later
// Standard HAP provider backed by the narrowly scoped native bootstrap verifier
// (tools/native-smoke/version.cpp + packages/remote-go/cabi). Exposes no remote
// desktop, file transfer, VPN, or key-signing entry points.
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
