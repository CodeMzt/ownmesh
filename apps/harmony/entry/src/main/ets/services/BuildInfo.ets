// SPDX-License-Identifier: GPL-3.0-or-later
// Build identity constants. APP_VERSION must equal the repository VERSION file and
// AppScope/app.json5 versionName; tests/check-project.mjs fails on drift.

export const APP_NAME: string = 'OwnMesh';
export const APP_VERSION: string = '1.0.0';
export const APP_VERSION_CODE: number = 1000000;
export const BUNDLE_NAME: string = 'test.ownmesh.app';
export const LICENSE_ID: string = 'GPL-3.0-or-later';
export const RELEASE_SIGNED: boolean = false;
export const ENGINE_STATUS: string = 'bootstrap_verifier_only';
// Enabled only when the extension, native kernel and NAPI bridge are staged together.
export const VPN_RUNTIME_LINKED: boolean = false;
