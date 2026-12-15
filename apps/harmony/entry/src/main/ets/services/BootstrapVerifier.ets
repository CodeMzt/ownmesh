// SPDX-License-Identifier: GPL-3.0-or-later
// The default HAP has no native modules. The separate verifier build uses a
// staged copy with the narrowly scoped provider in tools/native-smoke.
import { BootstrapVerifier } from '../core/locatorTrust';

export function getBootstrapVerifier(): BootstrapVerifier | null {
  return null;
}
