// SPDX-License-Identifier: GPL-3.0-or-later
// Synthetic preview fixtures for design review only. Every value below is made up
// for Preview data mode (example.preview.test domains, documentation-style overlay
// addresses, synthetic ids). No real hosts, credentials, tokens, or user data exist
// here, and none of this is ever used when Preview data is off.

import { DeviceRecord, emptyDevice, AccessRuleRecord, TrustedKeyRecord, SessionRecord, OverviewRecord, SessionView } from './Models';
import { normalizeGrant, denyGrant } from '../core/grants';

export const PREVIEW_INSTANCE_ID: string = 'inst_preview_review';
export const PREVIEW_ADMIN_ORIGIN: string = 'https://admin.ownmesh.preview.test';
export const PREVIEW_PORTAL_ORIGIN: string = 'https://mesh.ownmesh.preview.test';
export const PREVIEW_INTERNAL_ORIGIN: string = 'https://internal.ownmesh.preview.test';
export const PREVIEW_HEADSCALE_URL: string = 'https://hs.ownmesh.preview.test';
export const PREVIEW_SELF_ID: string = 'dev_preview_phone';
export const PREVIEW_SELF_NAME: string = 'preview-phone';

function deviceFixture(id: string, name: string, title: string, kind: string, status: string, online: boolean, managed: boolean,
  ipv4: string, ipv6: string, lastSeenAgoSec: number | null, remote: string, files: string, clipboard: boolean): DeviceRecord {
  const d = emptyDevice();
  d.id = id;
  d.name = name;
  d.displayTitle = title;
  d.kind = kind;
  d.status = status;
  d.online = online;
  d.stale = false;
  d.managed = managed;
  d.sourceEligible = kind === 'client' || kind === 'target';
  d.targetEligible = managed;
  d.ipv4 = ipv4;
  d.ipv6 = ipv6;
  d.lastSeenSec = lastSeenAgoSec === null ? null : Math.floor(Date.now() / 1000) - lastSeenAgoSec;
  d.access = normalizeGrant(remote, files, clipboard);
  d.isSelf = id === PREVIEW_SELF_ID;
  return d;
}

export function previewDevices(): DeviceRecord[] {
  return [
    deviceFixture('dev_preview_phone', 'preview-phone', 'Preview phone', 'client', 'active', true, false,
      '100.64.0.11', 'fd7a:115c:a1e0::11', 12, 'deny', 'deny', false),
    deviceFixture('dev_preview_studio', 'studio-workstation', 'Studio workstation', 'target', 'active', true, true,
      '100.64.0.21', 'fd7a:115c:a1e0::21', 5, 'control', 'write', true),
    deviceFixture('dev_preview_media', 'media-server', 'Media server', 'target', 'active', false, true,
      '100.64.0.31', 'fd7a:115c:a1e0::31', 10800, 'view', 'read', false),
    deviceFixture('dev_preview_lab', 'lab-laptop', 'Lab laptop', 'client', 'pending', false, false,
      '', '', null, 'deny', 'deny', false),
    deviceFixture('dev_preview_edge', 'edge-proxy', 'Edge proxy', 'proxy_only', 'active', true, false,
      '', '', 3, 'deny', 'deny', false),
    deviceFixture('dev_preview_old', 'old-laptop', 'Old laptop', 'client', 'disabled', false, false,
      '100.64.0.41', '', 86400, 'deny', 'deny', false),
  ];
}

export function previewAccessRules(): AccessRuleRecord[] {
  return [
    { source: 'preview-phone', target: 'studio-workstation', sourceId: 'dev_preview_phone', targetId: 'dev_preview_studio',
      grant: normalizeGrant('control', 'write', true) },
    { source: 'preview-phone', target: 'media-server', sourceId: 'dev_preview_phone', targetId: 'dev_preview_media',
      grant: normalizeGrant('view', 'read', false) },
  ];
}

export function previewTrustedKeys(): TrustedKeyRecord[] {
  const now = Date.now();
  return [
    { id: 'tk_preview_phone', device: 'preview-phone', deviceId: 'dev_preview_phone', kind: 'device', label: 'Preview phone key',
      createdAtMs: now - 3 * 86400000, lastUsedAtMs: now - 3600000 },
    { id: 'tk_preview_tablet', device: 'preview-tablet', deviceId: 'dev_preview_tablet', kind: 'device', label: 'Preview tablet key',
      createdAtMs: now - 10 * 86400000, lastUsedAtMs: now - 86400000 },
  ];
}

export function previewSessions(): SessionRecord[] {
  const now = Date.now();
  return [
    { id: 'sess_preview_current', address: '100.64.0.11', device: 'preview-phone', deviceId: 'dev_preview_phone', kind: 'device',
      createdAtMs: now - 3600000, lastUsedAtMs: now - 60000, fresh: true, freshUntilMs: now + 300000, current: true },
    { id: 'sess_preview_tablet', address: '100.64.0.12', device: 'preview-tablet', deviceId: 'dev_preview_tablet', kind: 'device',
      createdAtMs: now - 86400000, lastUsedAtMs: now - 7200000, fresh: false, freshUntilMs: 0, current: false },
  ];
}

export function previewSession(lang: string): SessionView {
  const now = Date.now();
  return {
    authenticated: true,
    csrf: 'preview-csrf-not-a-secret',
    deviceName: PREVIEW_SELF_NAME,
    deviceId: PREVIEW_SELF_ID,
    fresh: true,
    freshUntilMs: now + 300000,
    sessionId: 'sess_preview_current',
    expiresAtMs: now + 86400000,
    totpRequired: true,
    https: true,
  };
}

export function previewOverview(): OverviewRecord {
  const now = Date.now();
  return {
    collectedAtMs: now - 2000,
    egressPhase: 'active',
    services: [
      { id: 'headscale', status: 'ok' },
      { id: 'egress', status: 'ok' },
      { id: 'traffic_collector', status: 'ok' },
      { id: 'database', status: 'ok' },
    ],
    trafficAvailable: true,
    trafficStale: false,
    trafficAtMs: now - 2000,
    uploadBps: 184320,
    downloadBps: 1468006,
    uploadBytes: 786432000,
    downloadBytes: 5368709120,
    inventoryRevision: 42,
    inventoryStale: false,
    countsPending: 1,
    countsActive: 4,
    countsDisabled: 1,
    countsRevoked: 0,
  };
}
