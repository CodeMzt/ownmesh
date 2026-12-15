// SPDX-License-Identifier: GPL-3.0-or-later
// This module exposes only a C ABI version guard and bootstrap verification.
export const engineVersion: () => string | null;
export const trustVerifyBundle: (raw: string, locatorFingerprint: string, nowMs: number) => string | null;
